"""
OSI Secure SFTP Vault — Organization Admin & Multi-Org Management Router (Files.com-Grade)
Provides strict 3-tier isolation:
  1. Platform Super Admin APIs for managing Organizations & Partner Channels
  2. Organization Admin Portal (/org/login, /org/{org_slug}/admin) for managing up to 200+ clients,
     Groups, Folder ACLs, Built-in Automations, Live Sessions, and Org-scoped Audit Logs
  3. Org-scoped Client Onboarding (/org/{org_slug}/onboard)
"""

import os
import io
import csv
import asyncio
import posixpath
import secrets
import tempfile
import urllib.parse
from typing import Optional, Dict, Any
from fastapi import APIRouter, Request, Response, Form, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, EmailStr

from ..security.auth import AuthManager
from ..security.vfs import VFSJail
from ..core.webhooks import WebhookDispatcher
from ..core.plans import get_plan_spec, normalize_plan_tier, is_plan_expired
from ..core.identity import resolve_org_slug_from_host
from ..core.automations import AutomationEngine
from ..core.mailer import InviteMailer
from ..core.scheduler import CronSchedule, ScheduledTransferManager
from ..storage.sync import resolve_vault_target, delete_vault_target


def create_org_router(
    sftp_server_instance,
    templates,
    get_authenticated_admin,
    verify_same_origin,
    get_client_ip,
    web_rate_limiter,
) -> APIRouter:
    router = APIRouter()
    db = sftp_server_instance.db

    # --- Pydantic Schemas ---
    class CreateOrgRequest(BaseModel):
        slug: str
        name: str
        plan_tier: str = "enterprise"
        quota_gb: float = 50.0
        max_users: int = 2500
        max_connections: int = 0
        plan_expires_at: str = ""
        allowed_ips: str = "*"
        webhook_url: str = ""
        custom_domain: str = ""
        admin_username: Optional[str] = None
        admin_email: Optional[EmailStr] = None
        admin_password: Optional[str] = None

    class ToggleOrgRequest(BaseModel):
        org_id: str
        is_active: bool

    class UpdateOrgSettingsRequest(BaseModel):
        org_id: str
        quota_gb: Optional[float] = None
        max_users: Optional[int] = None
        max_connections: Optional[int] = None
        plan_tier: Optional[str] = None
        plan_expires_at: Optional[str] = None
        allowed_ips: Optional[str] = None
        webhook_url: Optional[str] = None
        custom_domain: Optional[str] = None

    class PartnerChannelRequest(BaseModel):
        source_org_id: str
        target_org_id: str
        label: str = ""

    class ToggleChannelRequest(BaseModel):
        channel_id: str
        is_active: bool

    class CreateOrgUserRequest(BaseModel):
        username: str
        email: EmailStr
        password: str
        role: str = "member"
        home_dir: str = "/"
        allowed_ips: str = "*"
        permissions: Optional[Dict[str, bool]] = None

    class InviteOrgUserRequest(BaseModel):
        email: EmailStr
        role: str = "member"
        home_dir: str = "/"

    class ToggleOrgUserRequest(BaseModel):
        user_id: str
        is_active: bool

    class UpdateOrgUserSecurityRequest(BaseModel):
        user_id: str
        role: Optional[str] = None
        home_dir: Optional[str] = None
        allowed_ips: Optional[str] = None
        permissions: Optional[Dict[str, bool]] = None

    class DeleteOrgUserRequest(BaseModel):
        user_id: str

    class CreateGroupRequest(BaseModel):
        name: str
        description: str = ""

    class GroupMemberRequest(BaseModel):
        group_id: str
        user_id: str
        action: str = "add"

    class SetFolderAclRequest(BaseModel):
        folder_path: str
        subject_type: str
        subject_id: str
        can_list: bool = True
        can_read: bool = True
        can_write: bool = False
        can_delete: bool = False
        can_mkdir: bool = False
        can_rename: bool = False
        recursive: bool = True

    class DeleteFolderAclRequest(BaseModel):
        perm_id: int

    class CreateAutomationRequest(BaseModel):
        name: str
        source_pattern: str = "/*"
        action_type: str = "COPY"
        target_folder: str = "/processed"
        target_org_id: str = ""
        check_non_empty: bool = True
        allowed_extensions: str = ""

    class ToggleAutomationRequest(BaseModel):
        rule_id: str
        is_active: bool

    class DeleteAutomationRequest(BaseModel):
        rule_id: str

    class OrgOnboardSubmitRequest(BaseModel):
        token: str
        username: str
        password: str
        totp_secret: str
        totp_code: str

    class CreateWorkspaceRequest(BaseModel):
        name: str
        root_folder: str = "/"
        description: str = ""

    class DeleteWorkspaceRequest(BaseModel):
        workspace_id: str

    class CreateApiKeyRequest(BaseModel):
        name: str
        scopes: str = "admin"
        expiry_days: int = 0

    class RevokeApiKeyRequest(BaseModel):
        key_id: str

    class CreateInboxRequest(BaseModel):
        title: str
        target_folder: str = "/inbox"
        password: str = ""
        allowed_extensions: str = ""
        max_file_mb: int = 100
        expiry_hours: int = 72
        max_uploads: int = 0

    class RevokeInboxRequest(BaseModel):
        token: str

    # --- Helpers (Cookie OR Programmatic X-OSI-API-Key / Bearer osi_ak_...) ---
    def _extract_api_key(request: Request) -> str:
        hdr = (request.headers.get("x-osi-api-key") or "").strip()
        if hdr:
            return hdr
        auth = (request.headers.get("authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            cand = auth[7:].strip()
            if cand.startswith("osi_ak_"):
                return cand
        return ""

    def _verify_org_csrf(request: Request):
        if _extract_api_key(request):
            return
        verify_same_origin(request)

    def get_authenticated_org_admin(request: Request, org_slug: Optional[str] = None) -> Optional[Dict[str, Any]]:
        raw_ak = _extract_api_key(request)
        if raw_ak:
            rec = db.orgs.authenticate_api_key(raw_ak)
            if not rec:
                return None
            user = db.orgs.get_org_user_by_id(rec["user_id"])
            if not user or not user.get("is_active") or user.get("role") != "org_admin":
                return None
            org = db.orgs.get_organization_by_id(rec["org_id"])
            if not org or not org.get("is_active") or is_plan_expired(org.get("plan_expires_at")):
                return None
            if org_slug and org["slug"].lower() != org_slug.strip().lower():
                return None
            return {"user": user, "org": org, "via_api_key": True}

        token = request.cookies.get("osi_org_session")
        if not token:
            return None
        subj = db.get_web_session(token, "org_admin")
        if not subj:
            return None
        user = db.orgs.get_org_user_by_id(subj)
        if not user or not user.get("is_active") or user.get("role") != "org_admin":
            return None
        org = db.orgs.get_organization_by_id(user["org_id"])
        if not org or not org.get("is_active") or is_plan_expired(org.get("plan_expires_at")):
            db.delete_web_session(token)
            return None
        if org_slug and org["slug"].lower() != org_slug.strip().lower():
            return None
        return {"user": user, "org": org, "via_api_key": False}

    def _require_org_admin(request: Request, org_slug: str) -> Dict[str, Any]:
        ctx = get_authenticated_org_admin(request, org_slug=org_slug)
        if not ctx:
            raise HTTPException(status_code=401, detail="Organization Admin authentication required.")
        return ctx

    # =========================================================================
    # 1. PLATFORM SUPER ADMIN -> ORGANIZATIONS & PARTNER CHANNELS
    # =========================================================================
    @router.get("/admin/api/orgs")
    async def admin_list_orgs(request: Request, q: str = "", limit: int = 100, offset: int = 0):
        if not get_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")
        safe_limit = max(1, min(500, int(limit)))
        safe_offset = max(0, int(offset))
        return JSONResponse({
            "organizations": db.orgs.list_organizations(search=q, limit=safe_limit, offset=safe_offset),
            "total_organizations": db.orgs.count_organizations(search=q),
            "limit": safe_limit,
            "offset": safe_offset,
            "partner_channels": db.orgs.list_partner_channels(),
        })

    @router.post("/admin/api/orgs/create")
    async def admin_create_org(req: CreateOrgRequest, request: Request):
        verify_same_origin(request)
        admin_user = get_authenticated_admin(request)
        if not admin_user:
            raise HTTPException(status_code=401, detail="Unauthorized")

        if req.webhook_url.strip() and not WebhookDispatcher._is_safe_webhook_url(req.webhook_url.strip()):
            return JSONResponse({"success": False, "error": "Invalid or disallowed webhook URL."})

        if req.admin_username and req.admin_email and req.admin_password:
            if len(req.admin_password) < 8:
                return JSONResponse({"success": False, "error": "Org Admin password must be at least 8 characters."})

        plan_tier = normalize_plan_tier(req.plan_tier)
        spec = get_plan_spec(plan_tier)
        quota_bytes = int(max(0.0, req.quota_gb) * 1024 * 1024 * 1024) if req.quota_gb > 0 else int(spec["default_quota_gb"] * 1024 * 1024 * 1024)
        max_conns = req.max_connections if req.max_connections > 0 else spec["max_connections"]

        try:
            org = db.orgs.create_organization(
                slug=req.slug,
                name=req.name,
                plan_tier=plan_tier,
                quota_bytes=quota_bytes,
                max_users=req.max_users,
                max_connections=max_conns,
                plan_expires_at=req.plan_expires_at,
                allowed_ips=req.allowed_ips,
                webhook_url=req.webhook_url,
                custom_domain=req.custom_domain,
            )
        except Exception as e:
            return JSONResponse({"success": False, "error": f"Failed to create organization: {e}"})

        created_admin = None
        if req.admin_username and req.admin_email and req.admin_password:
            p_hash, salt = AuthManager.hash_password(req.admin_password)
            try:
                created_admin = db.orgs.create_org_user(
                    org_id=org["id"],
                    username=req.admin_username,
                    email=str(req.admin_email),
                    password_hash=p_hash,
                    salt=salt,
                    role="org_admin",
                    home_dir="/",
                )
            except Exception as e:
                db.orgs.delete_organization(org["id"])
                return JSONResponse({"success": False, "error": f"Organization rollback (admin creation failed): {e}"})

        db.log_event(
            "ORG_CREATED",
            org["id"],
            get_client_ip(request),
            f"Super Admin '{admin_user}' created organization '{org['slug']}' ({org['name']})",
            org_id=org["id"],
        )
        return JSONResponse({
            "success": True,
            "organization": org,
            "org_admin": created_admin,
            "org_admin_url": f"/org/{org['slug']}/admin",
        })

    @router.post("/admin/api/orgs/toggle")
    async def admin_toggle_org(req: ToggleOrgRequest, request: Request):
        verify_same_origin(request)
        admin_user = get_authenticated_admin(request)
        if not admin_user:
            raise HTTPException(status_code=401, detail="Unauthorized")
        db.orgs.toggle_organization(req.org_id, req.is_active)
        kicked = 0
        if not req.is_active and hasattr(sftp_server_instance, "kick_org_sessions"):
            kicked = sftp_server_instance.kick_org_sessions(req.org_id)
        db.log_event(
            "ORG_STATUS_CHANGED",
            req.org_id,
            get_client_ip(request),
            f"Super Admin '{admin_user}' {'activated' if req.is_active else 'suspended'} organization '{req.org_id}' (kicked {kicked} SFTP sessions)",
            org_id=req.org_id,
        )
        return JSONResponse({"success": True, "kicked_sessions": kicked})

    @router.post("/admin/api/orgs/settings")
    async def admin_update_org_settings(req: UpdateOrgSettingsRequest, request: Request):
        verify_same_origin(request)
        if not get_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")
        if req.webhook_url is not None and req.webhook_url.strip() and not WebhookDispatcher._is_safe_webhook_url(req.webhook_url.strip()):
            return JSONResponse({"success": False, "error": "Invalid or disallowed webhook URL."})
        quota_bytes = int(max(0.0, req.quota_gb) * 1024 * 1024 * 1024) if req.quota_gb is not None else None
        db.orgs.update_organization_settings(
            org_id=req.org_id,
            quota_bytes=quota_bytes,
            max_users=req.max_users,
            max_connections=req.max_connections,
            plan_tier=normalize_plan_tier(req.plan_tier) if req.plan_tier is not None else None,
            plan_expires_at=req.plan_expires_at,
            allowed_ips=req.allowed_ips,
            webhook_url=req.webhook_url,
            custom_domain=req.custom_domain,
        )
        return JSONResponse({"success": True})

    @router.post("/admin/api/partner-channels/create")
    async def admin_create_partner_channel(req: PartnerChannelRequest, request: Request):
        verify_same_origin(request)
        admin_user = get_authenticated_admin(request)
        if not admin_user:
            raise HTTPException(status_code=401, detail="Unauthorized")
        try:
            ch = db.orgs.create_partner_channel(req.source_org_id, req.target_org_id, req.label)
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        db.log_event(
            "PARTNER_CHANNEL_APPROVED",
            req.source_org_id,
            get_client_ip(request),
            f"Super Admin '{admin_user}' approved B2B partner channel {req.source_org_id} -> {req.target_org_id}",
            org_id=req.source_org_id,
        )
        return JSONResponse({"success": True, "channel": ch})

    @router.post("/admin/api/partner-channels/toggle")
    async def admin_toggle_partner_channel(req: ToggleChannelRequest, request: Request):
        verify_same_origin(request)
        if not get_authenticated_admin(request):
            raise HTTPException(status_code=401, detail="Unauthorized")
        db.orgs.toggle_partner_channel(req.channel_id, req.is_active)
        return JSONResponse({"success": True})

    # =========================================================================
    # 2. ORGANIZATION ADMIN AUTH & DEDICATED PORTAL
    # =========================================================================
    @router.get("/org/login", response_class=HTMLResponse)
    async def org_login_page(request: Request, org_slug: str = ""):
        ctx = get_authenticated_org_admin(request)
        if ctx:
            return RedirectResponse(url=f"/org/{ctx['org']['slug']}/admin", status_code=302)
        detected_slug = org_slug or resolve_org_slug_from_host(db, request.headers.get("host", "")) or ""
        return templates.TemplateResponse(request=request, name="org_login.html", context={"error": None, "org_slug": detected_slug})

    @router.post("/org/login")
    async def org_login_submit(
        request: Request,
        org_slug: str = Form(...),
        username: str = Form(...),
        password: str = Form(...),
        totp_code: str = Form(""),
    ):
        client_ip = get_client_ip(request)
        rate_key = f"org_admin:{client_ip}"
        is_locked, remaining = web_rate_limiter.is_locked(rate_key)
        if is_locked:
            return templates.TemplateResponse(
                request=request,
                name="org_login.html",
                context={"error": f"Too many failed attempts. Locked for {remaining}s.", "org_slug": org_slug},
                status_code=429,
            )

        org = db.orgs.get_organization_by_slug(org_slug)
        if not org or not org.get("is_active"):
            web_rate_limiter.record_failure(rate_key)
            return templates.TemplateResponse(
                request=request,
                name="org_login.html",
                context={"error": "Organization not found or suspended.", "org_slug": org_slug},
                status_code=401,
            )

        if is_plan_expired(org.get("plan_expires_at")):
            db.log_event("PLAN_EXPIRED", org["id"], client_ip, f"Org Admin login rejected: '{org['slug']}' plan expired.", org_id=org["id"])
            return templates.TemplateResponse(
                request=request,
                name="org_login.html",
                context={"error": "Organization subscription plan has expired.", "org_slug": org_slug},
                status_code=403,
            )

        user = db.orgs.get_org_user(org["id"], username)
        if (
            not user
            or not user.get("is_active")
            or user.get("role") != "org_admin"
            or not AuthManager.verify_password(password, user["password_hash"], user["salt"])
        ):
            web_rate_limiter.record_failure(rate_key)
            db.log_event("ORG_ADMIN_LOGIN_FAIL", org["id"], client_ip, f"Failed Org Admin login for '{username}' in '{org['slug']}'", org_id=org["id"])
            return templates.TemplateResponse(
                request=request,
                name="org_login.html",
                context={"error": "Invalid Organization Admin credentials.", "org_slug": org_slug},
                status_code=401,
            )

        org_ips = org.get("allowed_ips") or "*"
        usr_ips = user.get("allowed_ips") or "*"
        if (org_ips != "*" and not AuthManager.validate_ip_whitelist(client_ip, org_ips)) or (
            usr_ips != "*" and not AuthManager.validate_ip_whitelist(client_ip, usr_ips)
        ):
            db.log_event("IP_BLOCKED", user["id"], client_ip, f"Org Admin login blocked by IP whitelist in '{org['slug']}'", org_id=org["id"])
            return templates.TemplateResponse(
                request=request,
                name="org_login.html",
                context={"error": "Access denied: IP not whitelisted for this organization.", "org_slug": org_slug},
                status_code=403,
            )

        if user.get("totp_enabled") and user.get("totp_secret"):
            clean_totp = (totp_code or "").strip()
            if not AuthManager.verify_totp(user["totp_secret"], clean_totp):
                web_rate_limiter.record_failure(rate_key)
                return templates.TemplateResponse(
                    request=request,
                    name="org_login.html",
                    context={"error": "Invalid 6-digit Authenticator MFA code.", "org_slug": org_slug},
                    status_code=401,
                )
            if not db.consume_totp_code(f"web_org_admin:{user['id']}", clean_totp):
                return templates.TemplateResponse(
                    request=request,
                    name="org_login.html",
                    context={"error": "TOTP code already used. Wait for the next 6-digit code.", "org_slug": org_slug},
                    status_code=401,
                )

        web_rate_limiter.record_success(rate_key)
        token = secrets.token_urlsafe(32)
        db.create_web_session(token, "org_admin", user["id"], ttl_seconds=43200)
        db.log_event("ORG_ADMIN_LOGIN", user["id"], client_ip, f"Org Admin '{user['username']}' logged into '{org['slug']}'", org_id=org["id"])

        resp = RedirectResponse(url=f"/org/{org['slug']}/admin", status_code=302)
        is_https = (request.url.scheme == "https" or os.environ.get("OSI_FORCE_SECURE_COOKIE") == "1")
        resp.set_cookie(key="osi_org_session", value=token, httponly=True, samesite="lax", secure=is_https)
        return resp

    @router.get("/org/logout")
    async def org_logout(request: Request):
        token = request.cookies.get("osi_org_session")
        if token:
            db.delete_web_session(token)
        resp = RedirectResponse(url="/org/login", status_code=302)
        resp.delete_cookie("osi_org_session")
        return resp

    @router.get("/org/{org_slug}/admin", response_class=HTMLResponse)
    async def org_admin_dashboard(request: Request, org_slug: str):
        ctx = get_authenticated_org_admin(request, org_slug=org_slug)
        if not ctx:
            return RedirectResponse(url=f"/org/login?org_slug={org_slug}", status_code=302)
        return templates.TemplateResponse(request=request, name="org_admin.html", context={
            "org": ctx["org"],
            "admin_user": ctx["user"],
        })

    @router.get("/org/{org_slug}/api/telemetry")
    async def org_telemetry(request: Request, org_slug: str, q: str = "", limit: int = 100, offset: int = 0):
        ctx = _require_org_admin(request, org_slug)
        org = ctx["org"]
        org_id = org["id"]
        safe_limit = max(1, min(500, int(limit)))
        safe_offset = max(0, int(offset))
        users = db.orgs.list_org_users(org_id, search=q, limit=safe_limit, offset=safe_offset)
        for u in users:
            u.pop("password_hash", None)
            u.pop("salt", None)
            u.pop("totp_secret", None)
        sessions = [
            s for s in sftp_server_instance.get_active_sessions()
            if s.get("org_id") == org_id
        ]
        return JSONResponse({
            "organization": org,
            "used_storage_bytes": db.orgs.get_org_used_bytes(org_id),
            "users": users,
            "total_users": db.orgs.count_org_users(org_id, search=q),
            "limit": safe_limit,
            "offset": safe_offset,
            "workspaces": db.orgs.list_workspaces(org_id),
            "api_keys": db.orgs.list_api_keys(org_id),
            "inboxes": db.orgs.list_inboxes(org_id),
            "groups": db.orgs.list_groups(org_id),
            "group_members": db.orgs.list_group_members_detailed(org_id),
            "folder_acls": db.orgs.list_folder_permissions(org_id),
            "share_links": db.shares.list_share_links(org_id) if hasattr(db, "shares") else [],
            "automations": db.orgs.list_automation_rules(org_id),
            "scheduled_transfers": db.orgs.list_scheduled_transfers(org_id),
            "transfer_jobs": db.orgs.list_transfer_jobs(org_id, limit=40),
            "partner_channels": db.orgs.list_partner_channels(org_id),
            "active_sessions": sessions,
            "audit_logs": db.orgs.get_org_audit_logs(org_id, limit=200),
        })

    @router.get("/org/{org_slug}/api/users")
    async def org_list_users_paginated(request: Request, org_slug: str, q: str = "", limit: int = 100, offset: int = 0):
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        safe_limit = max(1, min(500, int(limit)))
        safe_offset = max(0, int(offset))
        users = db.orgs.list_org_users(org_id, search=q, limit=safe_limit, offset=safe_offset)
        for u in users:
            u.pop("password_hash", None)
            u.pop("salt", None)
            u.pop("totp_secret", None)
        return JSONResponse({
            "users": users,
            "total_users": db.orgs.count_org_users(org_id, search=q),
            "limit": safe_limit,
            "offset": safe_offset,
        })

    # --- Org Admin: Client / User Management ---
    @router.post("/org/{org_slug}/api/users/create")
    async def org_create_user(req: CreateOrgUserRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        if len(req.password) < 8:
            return JSONResponse({"success": False, "error": "Password must be at least 8 characters."})
        p_hash, salt = AuthManager.hash_password(req.password)
        try:
            u = db.orgs.create_org_user(
                org_id=org_id,
                username=req.username,
                email=str(req.email),
                password_hash=p_hash,
                salt=salt,
                role=req.role,
                home_dir=req.home_dir,
                permissions=req.permissions,
                allowed_ips=req.allowed_ips,
            )
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        db.log_event(
            "ORG_USER_CREATED",
            u["id"],
            get_client_ip(request),
            f"Org Admin '{ctx['user']['username']}' created {req.role} '{u['username']}' (home: {u['home_dir']})",
            org_id=org_id,
        )
        u.pop("password_hash", None)
        u.pop("salt", None)
        return JSONResponse({"success": True, "user": u})

    @router.post("/org/{org_slug}/api/users/invite")
    async def org_invite_user(req: InviteOrgUserRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org = ctx["org"]
        max_users = int(org.get("max_users") or 0)
        if max_users > 0 and db.orgs.count_org_users(org["id"]) >= max_users:
            return JSONResponse({"success": False, "error": f"Organization user limit ({max_users}) reached."})
        token = db.orgs.create_org_invitation(org["id"], str(req.email), role=req.role, home_dir=req.home_dir)
        base_url = str(request.base_url).rstrip("/")
        invite_url = f"{base_url}/org/{org['slug']}/onboard?token={token}"
        mail_status = await asyncio.to_thread(
            InviteMailer.from_env().send_invitation_email,
            str(req.email),
            invite_url,
            org.get("name") or org["slug"],
            req.role,
        )
        db.log_event("ORG_INVITE_CREATED", org["id"], get_client_ip(request), f"Invited '{req.email}' to '{org['slug']}' (email_sent={mail_status['sent']})", org_id=org["id"])
        return JSONResponse({"success": True, "invite_url": invite_url, "token": token, "email_sent": mail_status["sent"]})

    @router.post("/org/{org_slug}/api/users/toggle")
    async def org_toggle_user(req: ToggleOrgUserRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        if req.user_id == ctx["user"]["id"] and not req.is_active:
            return JSONResponse({"success": False, "error": "Cannot suspend your own active Org Admin account."})
        db.orgs.toggle_org_user(org_id, req.user_id, req.is_active)
        kicked = 0
        if not req.is_active and hasattr(sftp_server_instance, "kick_user_sessions"):
            kicked = sftp_server_instance.kick_user_sessions(req.user_id)
        db.log_event(
            "ORG_USER_TOGGLED",
            req.user_id,
            get_client_ip(request),
            f"Org Admin '{ctx['user']['username']}' {'activated' if req.is_active else 'denied access for'} user '{req.user_id}' (kicked {kicked} SFTP sessions)",
            org_id=org_id,
        )
        return JSONResponse({"success": True, "kicked_sessions": kicked})

    @router.post("/org/{org_slug}/api/users/security")
    async def org_update_user_security(req: UpdateOrgUserSecurityRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        try:
            db.orgs.update_org_user_security(
                org_id=org_id,
                user_id=req.user_id,
                role=req.role,
                home_dir=req.home_dir,
                allowed_ips=req.allowed_ips,
                permissions=req.permissions,
            )
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        db.log_event("ORG_USER_SECURITY_UPDATED", req.user_id, get_client_ip(request), f"Updated security/home_dir for '{req.user_id}'", org_id=org_id)
        return JSONResponse({"success": True})

    @router.post("/org/{org_slug}/api/users/delete")
    async def org_delete_user(req: DeleteOrgUserRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        if req.user_id == ctx["user"]["id"]:
            return JSONResponse({"success": False, "error": "Cannot delete your own active Org Admin account."})
        if hasattr(sftp_server_instance, "kick_user_sessions"):
            sftp_server_instance.kick_user_sessions(req.user_id)
        db.orgs.delete_org_user(ctx["org"]["id"], req.user_id)
        db.log_event("ORG_USER_DELETED", req.user_id, get_client_ip(request), f"Deleted user '{req.user_id}'", org_id=ctx["org"]["id"])
        return JSONResponse({"success": True})

    # --- Org Admin: Groups & Folder ACLs ---
    @router.post("/org/{org_slug}/api/groups/create")
    async def org_create_group(req: CreateGroupRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        try:
            g = db.orgs.create_group(ctx["org"]["id"], req.name, req.description)
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        return JSONResponse({"success": True, "group": g})

    @router.post("/org/{org_slug}/api/groups/members")
    async def org_manage_group_member(req: GroupMemberRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        try:
            if req.action == "remove":
                db.orgs.remove_user_from_group(req.group_id, req.user_id)
            else:
                db.orgs.add_user_to_group(ctx["org"]["id"], req.group_id, req.user_id)
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        return JSONResponse({"success": True})

    @router.post("/org/{org_slug}/api/acls/set")
    async def org_set_folder_acl(req: SetFolderAclRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        try:
            db.orgs.set_folder_permission(
                org_id=ctx["org"]["id"],
                folder_path=req.folder_path,
                subject_type=req.subject_type,
                subject_id=req.subject_id,
                can_list=req.can_list,
                can_read=req.can_read,
                can_write=req.can_write,
                can_delete=req.can_delete,
                can_mkdir=req.can_mkdir,
                can_rename=req.can_rename,
                recursive=req.recursive,
            )
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        db.log_event(
            "FOLDER_ACL_UPDATED",
            ctx["org"]["id"],
            get_client_ip(request),
            f"Updated ACL on '{req.folder_path}' for {req.subject_type}:{req.subject_id}",
            org_id=ctx["org"]["id"],
        )
        return JSONResponse({"success": True})

    @router.post("/org/{org_slug}/api/acls/delete")
    async def org_delete_folder_acl(req: DeleteFolderAclRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        db.orgs.delete_folder_permission(ctx["org"]["id"], req.perm_id)
        return JSONResponse({"success": True})

    # --- Org Admin: Built-in Automation Rules ---
    @router.post("/org/{org_slug}/api/automations/create")
    async def org_create_automation(req: CreateAutomationRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        try:
            rule = db.orgs.create_automation_rule(
                org_id=ctx["org"]["id"],
                name=req.name,
                source_pattern=req.source_pattern,
                action_type=req.action_type,
                target_folder=req.target_folder,
                target_org_id=req.target_org_id,
                check_non_empty=req.check_non_empty,
                allowed_extensions=req.allowed_extensions,
            )
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        db.log_event("AUTOMATION_CREATED", ctx["org"]["id"], get_client_ip(request), f"Created automation '{rule['name']}' ({rule['action_type']})", org_id=ctx["org"]["id"])
        return JSONResponse({"success": True, "rule": rule})

    @router.post("/org/{org_slug}/api/automations/toggle")
    async def org_toggle_automation(req: ToggleAutomationRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        db.orgs.toggle_automation_rule(ctx["org"]["id"], req.rule_id, req.is_active)
        return JSONResponse({"success": True})

    @router.post("/org/{org_slug}/api/automations/delete")
    async def org_delete_automation(req: DeleteAutomationRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        db.orgs.delete_automation_rule(ctx["org"]["id"], req.rule_id)
        return JSONResponse({"success": True})

    # --- Org Admin: Files.com Workspaces ---
    @router.post("/org/{org_slug}/api/workspaces/create")
    async def org_create_workspace(req: CreateWorkspaceRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        try:
            ws = db.orgs.create_workspace(ctx["org"]["id"], req.name, req.root_folder, req.description)
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        db.log_event("WORKSPACE_CREATED", ctx["org"]["id"], get_client_ip(request), f"Created workspace '{ws['name']}' ({ws['root_folder']})", org_id=ctx["org"]["id"])
        return JSONResponse({"success": True, "workspace": ws})

    @router.post("/org/{org_slug}/api/workspaces/delete")
    async def org_delete_workspace(req: DeleteWorkspaceRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        db.orgs.delete_workspace(ctx["org"]["id"], req.workspace_id)
        return JSONResponse({"success": True})

    # --- Org Admin: Files.com Programmatic API Keys ---
    @router.post("/org/{org_slug}/api/apikeys/create")
    async def org_create_api_key(req: CreateApiKeyRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        key_data = db.orgs.create_api_key(
            org_id=ctx["org"]["id"],
            user_id=ctx["user"]["id"],
            name=req.name,
            scopes=req.scopes,
            expiry_days=req.expiry_days,
        )
        db.log_event("API_KEY_CREATED", ctx["user"]["id"], get_client_ip(request), f"Issued API key '{key_data['name']}' ({key_data['key_prefix']}...)", org_id=ctx["org"]["id"])
        return JSONResponse({"success": True, "api_key_record": key_data})

    @router.post("/org/{org_slug}/api/apikeys/revoke")
    async def org_revoke_api_key(req: RevokeApiKeyRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        db.orgs.revoke_api_key(ctx["org"]["id"], req.key_id)
        db.log_event("API_KEY_REVOKED", ctx["user"]["id"], get_client_ip(request), f"Revoked API key '{req.key_id}'", org_id=ctx["org"]["id"])
        return JSONResponse({"success": True})

    # --- Org Admin: Files.com External Inboxes (Encrypted Public Upload Links) ---
    @router.post("/org/{org_slug}/api/inboxes/create")
    async def org_create_inbox(req: CreateInboxRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        p_hash, salt = ("", "")
        if req.password:
            p_hash, salt = AuthManager.hash_password(req.password)
        ib = db.orgs.create_inbox(
            org_id=ctx["org"]["id"],
            created_by_id=ctx["user"]["id"],
            title=req.title,
            target_folder=req.target_folder,
            password_hash=p_hash,
            salt=salt,
            allowed_extensions=req.allowed_extensions,
            max_file_mb=req.max_file_mb,
            expiry_hours=req.expiry_hours,
            max_uploads=req.max_uploads,
        )
        base_url = str(request.base_url).rstrip("/")
        inbox_url = f"{base_url}/inbox/{ib['token']}"
        db.log_event("INBOX_CREATED", ctx["user"]["id"], get_client_ip(request), f"Created external inbox '{ib['title']}' -> '{ib['target_folder']}'", org_id=ctx["org"]["id"])
        return JSONResponse({"success": True, "token": ib["token"], "inbox_url": inbox_url, "expires_at": ib["expires_at"]})

    @router.post("/org/{org_slug}/api/inboxes/revoke")
    async def org_revoke_inbox(req: RevokeInboxRequest, request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        ok = db.orgs.revoke_inbox(ctx["org"]["id"], req.token)
        return JSONResponse({"success": ok})

    # --- Public Encrypted Inbox Gateway (/inbox/{token}) ---
    @router.get("/inbox/{token}", response_class=HTMLResponse)
    async def public_inbox_page(request: Request, token: str):
        ib = db.orgs.get_active_inbox(token)
        if not ib:
            return HTMLResponse("<h2>Inbox expired, revoked, or upload limit reached.</h2>", status_code=404)
        return templates.TemplateResponse(request=request, name="inbox_upload.html", context={
            "token": token,
            "title": ib["title"],
            "org_name": ib["org_name"],
            "has_password": bool(ib.get("password_hash")),
            "allowed_extensions": ib.get("allowed_extensions") or "",
            "max_file_mb": ib.get("max_file_mb") or 100,
            "expires_at": ib["expires_at"],
        })

    @router.post("/inbox/{token}/upload")
    async def public_inbox_upload(
        request: Request,
        token: str,
        file: UploadFile = File(...),
        password: str = Form(""),
    ):
        ib = db.orgs.get_active_inbox(token)
        if not ib:
            return JSONResponse({"success": False, "error": "Inbox expired, revoked, or upload limit reached."}, status_code=404)

        if ib.get("password_hash"):
            ok = await asyncio.to_thread(AuthManager.verify_password, password, ib["password_hash"], ib["salt"])
            if not ok:
                return JSONResponse({"success": False, "error": "Invalid inbox password."}, status_code=403)

        safe_name = os.path.basename((file.filename or "inbox_upload").replace("\x00", "")) or "inbox_upload"
        ext = os.path.splitext(safe_name)[1].lower()
        allowed_raw = (ib.get("allowed_extensions") or "").strip()
        if allowed_raw:
            allowed = {("." + e.strip().lstrip(".").lower()) for e in allowed_raw.split(",") if e.strip()}
            if allowed and ext not in allowed:
                return JSONResponse({"success": False, "error": f"Extension '{ext}' not permitted by this inbox."}, status_code=400)

        org_id = ib["org_id"]
        max_bytes = int(ib.get("max_file_mb") or 100) * 1024 * 1024
        vfs = VFSJail(
            sftp_server_instance.vault_root,
            org_id,
            ib["org_quota_bytes"],
            usage_fn=lambda oid=org_id: db.orgs.get_org_used_bytes(oid),
        )
        vpath = vfs.sanitize_virtual_path(posixpath.join(ib["target_folder"], safe_name))

        spool = tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024, mode="w+b")
        total_size = 0
        try:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > max_bytes:
                    return JSONResponse({"success": False, "error": f"File exceeds inbox limit ({ib['max_file_mb']} MB)."}, status_code=413)
                spool.write(chunk)

            if not vfs.check_quota(total_size, overwrite_vpath=vpath):
                return JSONResponse({"success": False, "error": "Organization storage quota exceeded."}, status_code=507)

            if not db.orgs.increment_inbox_upload(token):
                return JSONResponse({"success": False, "error": "Inbox upload cap reached."}, status_code=404)

            phys = vfs.resolve_physical_path(vpath, is_encrypted_file=True)
            os.makedirs(os.path.dirname(phys), exist_ok=True)
            plain_sz, sha256 = await asyncio.to_thread(
                sftp_server_instance.crypto.encrypt_file_stream, spool, phys, org_id, total_size
            )
        finally:
            try:
                spool.close()
            except Exception:
                pass

        client_ip = get_client_ip(request)
        db.orgs.save_org_file_metadata(org_id, vpath, plain_sz, sha256)
        db.log_event(
            "INBOX_FILE_UPLOAD",
            org_id,
            client_ip,
            f"External inbox '{ib['title']}' received '{vpath}' ({plain_sz} bytes, SHA-256: {sha256[:12]}...)",
            org_id=org_id,
        )
        await asyncio.to_thread(
            AutomationEngine.run_upload_automations_sync,
            db, sftp_server_instance.crypto, sftp_server_instance.vault_root,
            org_id, vpath, plain_sz, sha256, client_ip,
        )
        return JSONResponse({"success": True, "filename": safe_name, "size_bytes": plain_sz, "sha256": sha256})

    # =========================================================================
    # 3. ORG-SCOPED CLIENT ONBOARDING
    # =========================================================================
    @router.get("/org/{org_slug}/onboard", response_class=HTMLResponse)
    async def org_onboard_page(request: Request, org_slug: str, token: str = ""):
        inv = db.orgs.get_valid_org_invitation(token)
        if not inv or inv["org_slug"].lower() != org_slug.strip().lower():
            return HTMLResponse("<h2>Invalid or Expired Organization Invitation</h2>", status_code=400)
        totp_secret = AuthManager.generate_totp_secret()
        totp_uri = AuthManager.get_totp_uri(totp_secret, inv["email"], issuer_name=f"OSI Vault ({inv['org_slug']})")
        qr_b64 = AuthManager.generate_totp_qr_base64(totp_uri)
        return templates.TemplateResponse(request=request, name="org_onboard.html", context={
            "token": token,
            "inv": inv,
            "totp_secret": totp_secret,
            "qr_b64": qr_b64,
        })

    @router.post("/api/org/onboard/submit")
    async def org_onboard_submit(req: OrgOnboardSubmitRequest, request: Request):
        verify_same_origin(request)
        inv = db.orgs.get_valid_org_invitation(req.token)
        if not inv:
            return JSONResponse({"success": False, "error": "Invitation expired or already used."})
        ok_sec, clean_secret = AuthManager.validate_totp_secret(req.totp_secret)
        if not ok_sec:
            return JSONResponse({"success": False, "error": clean_secret})
        if not AuthManager.verify_totp(clean_secret, req.totp_code):
            return JSONResponse({"success": False, "error": "Invalid 6-digit Authenticator code."})
        if len(req.password) < 8:
            return JSONResponse({"success": False, "error": "Password must be at least 8 characters."})
        p_hash, salt = AuthManager.hash_password(req.password)
        try:
            u = db.orgs.create_org_user(
                org_id=inv["org_id"],
                username=req.username,
                email=inv["email"],
                password_hash=p_hash,
                salt=salt,
                role=inv["role"],
                home_dir=inv["home_dir"],
                totp_secret=clean_secret,
                totp_enabled=True,
            )
            db.orgs.mark_org_invitation_used(req.token)
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        db.log_event("ORG_USER_ONBOARDED", u["id"], get_client_ip(request), f"User '{u['username']}' onboarded to '{inv['org_slug']}'", org_id=inv["org_id"])
        return JSONResponse({"success": True, "org_slug": inv["org_slug"], "username": u["username"]})

    # =========================================================================
    # 4. ORG ADMIN: VAULT FILE EXPLORER, USER SSH KEYS, SETTINGS, KICK & AUDIT
    # =========================================================================
    @router.get("/org/{org_slug}/api/files")
    async def org_list_files(request: Request, org_slug: str):
        ctx = _require_org_admin(request, org_slug)
        org = ctx["org"]
        org_id = org["id"]
        vfs = VFSJail(sftp_server_instance.vault_root, org_id, int(org.get("quota_bytes") or 0))
        folders = ["/"]
        if os.path.isdir(vfs.org_root):
            for dp, dnames, _ in os.walk(vfs.org_root):
                dnames.sort()
                rel = os.path.relpath(dp, vfs.org_root)
                if rel != ".":
                    folders.append("/" + rel.replace("\\", "/"))
        files_map = db.orgs.list_org_files_metadata(org_id)
        files = [{"virtual_path": vp, **meta} for vp, meta in sorted(files_map.items())]
        return JSONResponse({"files": files, "folders": folders, "used_storage_bytes": db.orgs.get_org_used_bytes(org_id)})

    @router.post("/org/{org_slug}/api/files/mkdir")
    async def org_files_mkdir(request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        body = await request.json()
        org_id = ctx["org"]["id"]
        vfs = VFSJail(sftp_server_instance.vault_root, org_id, int(ctx["org"].get("quota_bytes") or 0))
        vpath = vfs.sanitize_virtual_path(body.get("folder_path", "/"))
        if vpath == "/":
            return JSONResponse({"success": False, "error": "Invalid folder name."})
        phys_dir = vfs.resolve_physical_path(vpath, is_encrypted_file=False)
        phys_enc = vfs.resolve_physical_path(vpath, is_encrypted_file=True)
        if os.path.isfile(phys_enc):
            return JSONResponse({"success": False, "error": "A file already exists at this path."})
        os.makedirs(phys_dir, exist_ok=True)
        db.log_event("ORG_DIR_CREATE", ctx["user"]["id"], get_client_ip(request), f"Org Admin created folder '{vpath}'", org_id=org_id)
        return JSONResponse({"success": True, "folder_path": vpath})

    @router.post("/org/{org_slug}/api/files/upload")
    async def org_files_upload(request: Request, org_slug: str, file: UploadFile = File(...), folder: str = Form("/")):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org = ctx["org"]
        org_id = org["id"]
        vfs = VFSJail(
            sftp_server_instance.vault_root,
            org_id,
            int(org.get("quota_bytes") or 0),
            usage_fn=lambda: db.orgs.get_org_used_bytes(org_id),
            existing_size_fn=lambda vp: (db.orgs.get_org_file_metadata(org_id, vp) or {}).get("file_size_bytes", 0),
        )
        safe_folder = vfs.sanitize_virtual_path(folder or "/")
        safe_name = os.path.basename((file.filename or "uploaded_file").replace("\x00", "")) or "uploaded_file"
        vpath = vfs.sanitize_virtual_path(posixpath.join(safe_folder, safe_name))

        spool = tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024, mode="w+b")
        total_size = 0
        try:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_size += len(chunk)
                spool.write(chunk)
            if not vfs.check_quota(total_size, overwrite_vpath=vpath):
                return JSONResponse({"success": False, "error": "Organization storage quota exceeded."})
            phys = vfs.resolve_physical_path(vpath, is_encrypted_file=True)
            os.makedirs(os.path.dirname(phys), exist_ok=True)
            plain_sz, sha256 = await asyncio.to_thread(
                sftp_server_instance.crypto.encrypt_file_stream, spool, phys, org_id, total_size
            )
        finally:
            try:
                spool.close()
            except Exception:
                pass

        client_ip = get_client_ip(request)
        db.orgs.save_org_file_metadata(org_id, vpath, plain_sz, sha256)
        db.log_event("ORG_FILE_UPLOAD", ctx["user"]["id"], client_ip, f"Org Admin uploaded '{vpath}' ({plain_sz} bytes)", org_id=org_id)
        await asyncio.to_thread(
            AutomationEngine.run_upload_automations_sync,
            db, sftp_server_instance.crypto, sftp_server_instance.vault_root,
            org_id, vpath, plain_sz, sha256, client_ip,
        )
        return JSONResponse({"success": True, "virtual_path": vpath, "size_bytes": plain_sz, "sha256": sha256})

    @router.get("/org/{org_slug}/api/files/download")
    async def org_files_download(request: Request, org_slug: str, path: str):
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        vfs = VFSJail(sftp_server_instance.vault_root, org_id, 0)
        vpath = vfs.sanitize_virtual_path(path)
        sync = getattr(sftp_server_instance.crypto, "storage_sync", None)
        target = await asyncio.to_thread(resolve_vault_target, vfs, sync, vpath)
        if not target:
            raise HTTPException(status_code=404, detail="File not found in org vault.")
        reader = await asyncio.to_thread(sftp_server_instance.crypto.open_decrypted_reader, target, org_id)
        db.log_event("ORG_FILE_DOWNLOAD", ctx["user"]["id"], get_client_ip(request), f"Org Admin downloaded '{vpath}'", org_id=org_id)
        fname = posixpath.basename(vpath)
        clean_name = fname.replace("\r", "").replace("\n", "")
        utf8_quoted = urllib.parse.quote(clean_name)

        def _stream():
            try:
                while True:
                    c = reader.read(1024 * 1024)
                    if not c:
                        break
                    yield c
            finally:
                reader.close()

        return StreamingResponse(
            _stream(),
            media_type="application/octet-stream",
            headers={
                "Content-Length": str(reader.total_size),
                "Content-Disposition": f'attachment; filename="{clean_name}"; filename*=UTF-8\'\'{utf8_quoted}',
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.post("/org/{org_slug}/api/files/delete")
    async def org_files_delete(request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        body = await request.json()
        vfs = VFSJail(sftp_server_instance.vault_root, org_id, 0)
        vpath = vfs.sanitize_virtual_path(body.get("virtual_path", ""))
        deleted = delete_vault_target(vfs, getattr(sftp_server_instance.crypto, "storage_sync", None), vpath)
        if deleted:
            db.orgs.delete_org_file_metadata(org_id, vpath)
            db.log_event("ORG_FILE_DELETE", ctx["user"]["id"], get_client_ip(request), f"Org Admin deleted '{vpath}'", org_id=org_id)
            return JSONResponse({"success": True})
        return JSONResponse({"success": False, "error": "File not found."})

    @router.post("/org/{org_slug}/api/shares/create")
    async def org_shares_create(request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        body = await request.json()
        vfs = VFSJail(sftp_server_instance.vault_root, org_id, 0)
        vpath = vfs.sanitize_virtual_path(body.get("virtual_path", ""))
        if not (os.path.isfile(vfs.resolve_physical_path(vpath, True)) or os.path.isfile(vfs.resolve_physical_path(vpath, False))):
            return JSONResponse({"success": False, "error": "File not found in org vault."})
        pw = body.get("password") or ""
        p_hash, salt = AuthManager.hash_password(pw) if pw else ("", "")
        link = db.shares.create_share_link(
            scope_id=org_id,
            org_id=org_id,
            created_by_id=ctx["user"]["id"],
            created_by_name=ctx["user"]["username"],
            virtual_path=vpath,
            password_hash=p_hash,
            salt=salt,
            expiry_hours=int(body.get("expiry_hours") or 24),
            max_downloads=int(body.get("max_downloads") or 0),
        )
        share_url = f"{str(request.base_url).rstrip('/')}/s/{link['token']}"
        return JSONResponse({"success": True, "token": link["token"], "share_url": share_url})

    @router.post("/org/{org_slug}/api/shares/revoke")
    async def org_shares_revoke(request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        body = await request.json()
        ok = db.shares.revoke_share_link(ctx["org"]["id"], body.get("token", ""))
        return JSONResponse({"success": ok})

    # --- User SSH Keys (Org Admin Self-Management for Bots & Users) ---
    @router.get("/org/{org_slug}/api/users/{user_id}/keys")
    async def org_list_user_keys(request: Request, org_slug: str, user_id: str):
        ctx = _require_org_admin(request, org_slug)
        u = db.orgs.get_org_user_by_id(user_id)
        if not u or u["org_id"] != ctx["org"]["id"]:
            raise HTTPException(status_code=404, detail="User not found in organization.")
        return JSONResponse({"keys": db.orgs.list_org_ssh_public_keys(user_id)})

    @router.post("/org/{org_slug}/api/users/{user_id}/keys/add")
    async def org_add_user_key(request: Request, org_slug: str, user_id: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        u = db.orgs.get_org_user_by_id(user_id)
        if not u or u["org_id"] != ctx["org"]["id"]:
            return JSONResponse({"success": False, "error": "User not found in organization."})
        body = await request.json()
        try:
            _, fp = AuthManager.parse_and_validate_public_key(body.get("public_key", ""))
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        kid = db.orgs.add_org_ssh_public_key(ctx["org"]["id"], user_id, body.get("key_title", "Org Admin Key"), body.get("public_key", ""), fp)
        db.log_event("ORG_SSH_KEY_ADDED", user_id, get_client_ip(request), f"Added SSH key for '{u['username']}' ({fp})", org_id=ctx["org"]["id"])
        return JSONResponse({"success": True, "key_id": kid, "fingerprint": fp})

    @router.post("/org/{org_slug}/api/users/{user_id}/keys/delete")
    async def org_delete_user_key(request: Request, org_slug: str, user_id: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        u = db.orgs.get_org_user_by_id(user_id)
        if not u or u["org_id"] != ctx["org"]["id"]:
            return JSONResponse({"success": False, "error": "User not found in organization."})
        body = await request.json()
        db.orgs.delete_org_ssh_public_key(int(body.get("key_id")), user_id)
        return JSONResponse({"success": True})

    # --- Org Security Settings, Session Kick & CSV Audit Export ---
    @router.post("/org/{org_slug}/api/settings")
    async def org_update_settings(request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        body = await request.json()
        wh = (body.get("webhook_url") or "").strip()
        if wh and not WebhookDispatcher._is_safe_webhook_url(wh):
            return JSONResponse({"success": False, "error": "Invalid or disallowed webhook URL."})
        allowed_ips = (body.get("allowed_ips") or "*").strip() or "*"
        db.orgs.update_organization_settings(org_id=org_id, allowed_ips=allowed_ips, webhook_url=wh)
        db.log_event("ORG_SETTINGS_UPDATED", ctx["user"]["id"], get_client_ip(request), f"Updated Org IP/Webhook rules", org_id=org_id)
        return JSONResponse({"success": True})

    @router.post("/org/{org_slug}/api/sessions/kick")
    async def org_kick_session(request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        body = await request.json()
        sid = body.get("session_id", "")
        org_sessions = [s for s in sftp_server_instance.get_active_sessions() if s.get("org_id") == ctx["org"]["id"] and s.get("session_id") == sid]
        if not org_sessions:
            return JSONResponse({"success": False, "error": "Session not found in your organization."})
        ok = sftp_server_instance.kick_session(sid)
        if ok:
            db.log_event("ORG_SESSION_KICKED", ctx["user"]["id"], get_client_ip(request), f"Terminated SFTP session '{sid}'", org_id=ctx["org"]["id"])
        return JSONResponse({"success": ok})

    @router.get("/org/{org_slug}/api/audit/export.csv")
    async def org_export_audit_csv(request: Request, org_slug: str):
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        rows = db.orgs.get_org_audit_logs(org_id, limit=5000)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ID", "Timestamp_UTC", "Action", "Subject_ID", "IP_Address", "Details"])

        def _safe_csv(val):
            s = str(val or "")
            return ("'" + s) if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s

        for r in rows:
            writer.writerow([r.get("id"), r.get("created_at"), _safe_csv(r.get("action")), _safe_csv(r.get("tenant_id")), _safe_csv(r.get("ip_address")), _safe_csv(r.get("details"))])
        buf.seek(0)
        return StreamingResponse(
            iter([buf.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{org_slug}_audit_log.csv"'},
        )

    @router.get("/org/{org_slug}/api/audit/verify")
    async def org_verify_audit(request: Request, org_slug: str):
        _require_org_admin(request, org_slug)
        return JSONResponse(db.verify_audit_chain())

    # =========================================================================
    # 5. ORG ADMIN: SCHEDULED TRANSFERS & RATE-CONTROLLED BATCH FAN-OUT QUEUE
    # =========================================================================
    def _get_scheduler() -> ScheduledTransferManager:
        mgr = getattr(sftp_server_instance, "scheduler", None)
        if mgr is not None:
            return mgr
        return ScheduledTransferManager(db, sftp_server_instance.crypto, sftp_server_instance.vault_root)

    @router.get("/org/{org_slug}/api/schedules")
    async def org_list_schedules(request: Request, org_slug: str):
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        return JSONResponse({
            "scheduled_transfers": db.orgs.list_scheduled_transfers(org_id),
            "transfer_jobs": db.orgs.list_transfer_jobs(org_id, limit=40),
        })

    @router.post("/org/{org_slug}/api/schedules/create")
    async def org_create_schedule(request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        body = await request.json()
        try:
            norm_expr = CronSchedule.validate_and_normalize(body.get("schedule_expr", ""))
            next_run = CronSchedule.compute_next_run(norm_expr)
            sch = db.orgs.create_scheduled_transfer(
                org_id=org_id,
                name=body.get("name", "Scheduled Transfer"),
                source_pattern=body.get("source_pattern", "/*"),
                action_type=body.get("action_type", "FANOUT_TO_USERS"),
                target_folder=body.get("target_folder", "/dispatches/{username}"),
                schedule_expr=norm_expr,
                next_run_at=next_run,
                target_org_id=body.get("target_org_id", ""),
                target_group_id=body.get("target_group_id", ""),
                allowed_extensions=body.get("allowed_extensions", ""),
                check_non_empty=bool(body.get("check_non_empty", True)),
                max_concurrency=int(body.get("max_concurrency") or 32),
            )
        except Exception as e:
            return JSONResponse({"success": False, "error": str(e)})
        db.log_event(
            "SCHEDULE_CREATED",
            ctx["user"]["id"],
            get_client_ip(request),
            f"Created schedule '{sch['name']}' ({sch['schedule_expr']} -> {sch['action_type']})",
            org_id=org_id,
        )
        return JSONResponse({"success": True, "schedule": sch})

    @router.post("/org/{org_slug}/api/schedules/toggle")
    async def org_toggle_schedule(request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        body = await request.json()
        sch_id = body.get("schedule_id", "")
        sch = db.orgs.get_scheduled_transfer(org_id, sch_id)
        if not sch:
            return JSONResponse({"success": False, "error": "Schedule not found."})
        active = bool(body.get("is_active", True))
        nxt = None
        if active:
            try:
                nxt = CronSchedule.compute_next_run(sch["schedule_expr"])
            except Exception:
                nxt = None
        db.orgs.toggle_scheduled_transfer(org_id, sch_id, active, next_run_at=nxt)
        return JSONResponse({"success": True})

    @router.post("/org/{org_slug}/api/schedules/run-now")
    async def org_run_schedule_now(request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        org_id = ctx["org"]["id"]
        body = await request.json()
        sch_id = body.get("schedule_id", "")
        mgr = _get_scheduler()
        job = mgr.enqueue_schedule_now(org_id, sch_id)
        if not job:
            return JSONResponse({"success": False, "error": "Schedule not found."})
        claimed = db.orgs.claim_pending_transfer_jobs(limit=10)
        target_job = next((j for j in claimed if j["id"] == job["id"]), None)
        res = {"status": "PENDING", "completed": 0, "failed": 0}
        if target_job:
            res = await asyncio.to_thread(mgr.process_claimed_job_sync, target_job)
        # Process any other claimed jobs without dropping them
        for other in claimed:
            if other["id"] != job["id"]:
                asyncio.create_task(asyncio.to_thread(mgr.process_claimed_job_sync, other))
        return JSONResponse({"success": True, "job_id": job["id"], "result": res})

    @router.post("/org/{org_slug}/api/schedules/delete")
    async def org_delete_schedule(request: Request, org_slug: str):
        _verify_org_csrf(request)
        ctx = _require_org_admin(request, org_slug)
        body = await request.json()
        db.orgs.delete_scheduled_transfer(ctx["org"]["id"], body.get("schedule_id", ""))
        return JSONResponse({"success": True})

    return router
