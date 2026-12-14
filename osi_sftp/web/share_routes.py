"""
OSI Secure SFTP Vault — External Share Links Router
Supports creating, listing, revoking, and securely downloading encrypted vault files via /s/{token}.
"""

import os
import asyncio
import posixpath
from typing import Optional
from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

from ..security.auth import AuthManager
from ..security.vfs import VFSJail
from ..core.identity import evaluate_folder_permission, to_org_vpath


def create_share_router(
    sftp_server_instance,
    templates,
    get_authenticated_tenant,
    verify_same_origin,
    get_client_ip,
    encode_content_disposition,
) -> APIRouter:
    router = APIRouter()
    db = sftp_server_instance.db
    crypto = sftp_server_instance.crypto

    class CreateShareRequest(BaseModel):
        virtual_path: str
        password: str = ""
        expiry_hours: int = 24
        max_downloads: int = 0

    class RevokeShareRequest(BaseModel):
        token: str

    @router.post("/client/api/shares/create")
    async def client_create_share(req: CreateShareRequest, request: Request):
        verify_same_origin(request)
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")

        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        vfs = VFSJail(sftp_server_instance.vault_root, scope_id, tenant["quota_bytes"], home_dir=tenant.get("home_dir", "/"))
        vpath = vfs.sanitize_virtual_path(req.virtual_path)
        if not evaluate_folder_permission(db, tenant, vpath, "read"):
            return JSONResponse({"success": False, "error": "Read permission disabled for this file."})

        p_enc = vfs.resolve_physical_path(vpath, is_encrypted_file=True)
        p_raw = vfs.resolve_physical_path(vpath, is_encrypted_file=False)
        if not (os.path.isfile(p_enc) or os.path.isfile(p_raw)):
            return JSONResponse({"success": False, "error": "File not found in vault."})

        org_vpath = to_org_vpath(tenant, vpath)
        pwd_hash, salt = ("", "")
        if req.password:
            pwd_hash, salt = AuthManager.hash_password(req.password)

        link = db.shares.create_share_link(
            scope_id=scope_id,
            org_id=tenant.get("org_id") or "",
            created_by_id=tenant["id"],
            created_by_name=tenant["username"],
            virtual_path=org_vpath,
            password_hash=pwd_hash,
            salt=salt,
            expiry_hours=req.expiry_hours,
            max_downloads=req.max_downloads,
        )
        base_url = str(request.base_url).rstrip("/")
        share_url = f"{base_url}/s/{link['token']}"
        db.log_event(
            "SHARE_LINK_CREATED",
            tenant["id"],
            get_client_ip(request),
            f"Created share link for '{org_vpath}' (expires: {link['expires_at']}, max_dl: {link['max_downloads']})",
            org_id=tenant.get("org_id") or "",
        )
        return JSONResponse({
            "success": True,
            "token": link["token"],
            "share_url": share_url,
            "expires_at": link["expires_at"],
            "max_downloads": link["max_downloads"],
        })

    @router.get("/client/api/shares/list")
    async def client_list_shares(request: Request):
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")
        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        only_creator = None if tenant.get("role") == "org_admin" else tenant["id"]
        return JSONResponse({"shares": db.shares.list_share_links(scope_id, created_by_id=only_creator)})

    @router.post("/client/api/shares/revoke")
    async def client_revoke_share(req: RevokeShareRequest, request: Request):
        verify_same_origin(request)
        tenant = get_authenticated_tenant(request)
        if not tenant:
            raise HTTPException(status_code=401, detail="Unauthorized")
        scope_id = tenant.get("vault_scope_id") or tenant["id"]
        creator_filter = None if tenant.get("role") in ("org_admin", "legacy_tenant") else tenant["id"]
        ok = db.shares.revoke_share_link(scope_id, req.token, created_by_id=creator_filter)
        if ok:
            db.log_event("SHARE_LINK_REVOKED", tenant["id"], get_client_ip(request), f"Revoked share link '{req.token[:8]}...'", org_id=tenant.get("org_id") or "")
        return JSONResponse({"success": ok})

    @router.get("/s/{token}", response_class=HTMLResponse)
    async def share_landing(request: Request, token: str):
        link = db.shares.get_active_share_link(token)
        if not link:
            return HTMLResponse("<h2>Share link expired, revoked, or download limit reached.</h2>", status_code=404)
        return templates.TemplateResponse(request=request, name="share_download.html", context={
            "token": token,
            "filename": posixpath.basename(link["virtual_path"]),
            "has_password": bool(link.get("password_hash")),
            "expires_at": link["expires_at"],
            "error": None,
        })

    @router.post("/s/{token}/download")
    async def share_download_submit(request: Request, token: str, password: str = Form("")):
        link = db.shares.get_active_share_link(token)
        if not link:
            raise HTTPException(status_code=404, detail="Share link expired, revoked, or download limit reached.")

        if link.get("password_hash"):
            ok = await asyncio.to_thread(AuthManager.verify_password, password, link["password_hash"], link["salt"])
            if not ok:
                return templates.TemplateResponse(request=request, name="share_download.html", context={
                    "token": token,
                    "filename": posixpath.basename(link["virtual_path"]),
                    "has_password": True,
                    "expires_at": link["expires_at"],
                    "error": "Incorrect share password.",
                }, status_code=403)

        scope_id = link["scope_id"]
        vfs = VFSJail(sftp_server_instance.vault_root, scope_id, 0)
        p_enc = vfs.resolve_physical_path(link["virtual_path"], is_encrypted_file=True)
        p_raw = vfs.resolve_physical_path(link["virtual_path"], is_encrypted_file=False)
        target = p_enc if os.path.isfile(p_enc) else (p_raw if os.path.isfile(p_raw) else None)
        if not target:
            raise HTTPException(status_code=404, detail="Shared file no longer exists.")

        if not db.shares.increment_download(token):
            raise HTTPException(status_code=404, detail="Share download limit reached.")

        client_ip = get_client_ip(request)
        reader = await asyncio.to_thread(crypto.open_decrypted_reader, target, scope_id)
        db.log_event(
            "SHARE_LINK_DOWNLOAD",
            link["created_by_id"],
            client_ip,
            f"External download of '{link['virtual_path']}' via share link '{token[:8]}...'",
            org_id=link.get("org_id") or "",
        )

        def _stream():
            try:
                while True:
                    chunk = reader.read(1024 * 1024)
                    if not chunk:
                        break
                    yield chunk
            finally:
                reader.close()

        filename = posixpath.basename(link["virtual_path"])
        return StreamingResponse(
            _stream(),
            media_type="application/octet-stream",
            headers={
                "Content-Length": str(reader.total_size),
                "Content-Disposition": encode_content_disposition("attachment", filename),
                "X-Content-Type-Options": "nosniff",
            },
        )

    return router
