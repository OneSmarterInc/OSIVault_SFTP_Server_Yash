"""
OSI Secure SFTP Vault — Unified Identity & Folder ACL Resolver
Supports:
  1. Namespaced multi-org SFTP/Web logins:
       - org_slug/username  (e.g. apollo_hospital/rahul)
       - org_slug\\username
       - username@org_slug  (when org_slug exists in organizations)
  2. Full backward compatibility with legacy single-tenant accounts
  3. Files.com-style Group & Folder-level RBAC (longest-prefix ACL matching)
"""

import posixpath
from typing import Optional, Dict, Any, Tuple, List
from ..database.org_store import normalize_folder_path
from ..security.auth import AuthManager


_ACTION_TO_BASE_PERM = {
    "list": None,  # allowed if user is active unless folder ACL explicitly restricts
    "read": "download",
    "write": "upload",
    "delete": "delete",
    "mkdir": "mkdir",
    "rename": "rename",
}

_ACTION_TO_ACL_COL = {
    "list": "can_list",
    "read": "can_read",
    "write": "can_write",
    "delete": "can_delete",
    "mkdir": "can_mkdir",
    "rename": "can_rename",
}


def parse_namespaced_login(login_str: str, org_slug_hint: Optional[str] = None) -> Tuple[Optional[str], str]:
    """Splits 'org_slug/user', 'org_slug\\user', or 'user@org_slug' into (org_slug, username)."""
    raw = (login_str or "").strip()
    if org_slug_hint and org_slug_hint.strip():
        hint = org_slug_hint.strip().lower()
        for sep in ("/", "\\"):
            if raw.startswith(hint + sep):
                return hint, raw[len(hint) + 1:].strip()
        return hint, raw

    for sep in ("/", "\\"):
        if sep in raw:
            left, right = raw.split(sep, 1)
            if left.strip() and right.strip():
                return left.strip().lower(), right.strip()

    if "@" in raw:
        left, right = raw.rsplit("@", 1)
        # Only treat as org_slug if right side has no dot (distinguishes rahul@apollo_hospital from rahul@gmail.com)
        if left.strip() and right.strip() and "." not in right:
            return right.strip().lower(), left.strip()

    return None, raw


def resolve_identity(
    db,
    login_str: str,
    org_slug_hint: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Resolves an SFTP or Web login string into a unified SessionIdentity dict.
    Checks multi-org namespace first, then falls back to legacy tenants seamlessly.
    """
    org_slug, username = parse_namespaced_login(login_str, org_slug_hint=org_slug_hint)

    if org_slug and hasattr(db, "orgs"):
        org = db.orgs.get_organization_by_slug(org_slug)
        if org:
            user = db.orgs.get_org_user(org["id"], username)
            if not user:
                return None
            org_active = bool(org.get("is_active"))
            user_active = bool(user.get("is_active"))
            return {
                "mode": "org_user",
                "id": user["id"],
                "vault_scope_id": org["id"],
                "org_id": org["id"],
                "org_slug": org["slug"],
                "org_name": org["name"],
                "org": org,
                "user": user,
                "username": user["username"],
                "email": user["email"],
                "password_hash": user.get("password_hash") or "",
                "salt": user.get("salt") or "",
                "totp_secret": user.get("totp_secret") or "",
                "totp_enabled": bool(user.get("totp_enabled")),
                "role": user.get("role") or "member",
                "home_dir": user.get("home_dir") or "/",
                "is_active": org_active and user_active,
                "org_is_active": org_active,
                "user_is_active": user_active,
                "quota_bytes": int(user.get("quota_bytes") or 0) or int(org.get("quota_bytes") or 0),
                "max_connections": int(org.get("max_connections") or 0),
                "plan_expires_at": org.get("plan_expires_at") or "",
                "org_allowed_ips": org.get("allowed_ips") or "*",
                "allowed_ips": user.get("allowed_ips") or "*",
                "webhook_url": org.get("webhook_url") or "",
                "permissions": user.get("permissions") or {},
            }
        # If an explicit org_slug was given and org doesn't exist, don't leak into legacy tenants
        return None

    # Legacy single-tenant fallback (preserves 100% existing behavior)
    tenant = db.get_tenant_by_username_or_email(login_str)
    if not tenant:
        return None
    return {
        "mode": "legacy_tenant",
        "id": tenant["id"],
        "vault_scope_id": tenant["id"],
        "org_id": "",
        "org_slug": "",
        "org_name": tenant.get("organization_name") or "",
        "org": None,
        "user": tenant,
        "username": tenant["username"],
        "email": tenant["email"],
        "password_hash": tenant.get("password_hash") or "",
        "salt": tenant.get("salt") or "",
        "totp_secret": tenant.get("totp_secret") or "",
        "totp_enabled": bool(tenant.get("totp_enabled")),
        "role": "legacy_tenant",
        "home_dir": "/",
        "is_active": bool(tenant.get("is_active")),
        "org_is_active": True,
        "user_is_active": bool(tenant.get("is_active")),
        "quota_bytes": int(tenant.get("quota_bytes") or 0),
        "max_connections": int(tenant.get("max_connections") or 0),
        "plan_expires_at": tenant.get("plan_expires_at") or "",
        "org_allowed_ips": "*",
        "allowed_ips": tenant.get("allowed_ips") or "*",
        "webhook_url": tenant.get("webhook_url") or "",
        "permissions": tenant.get("permissions") or {},
    }


def check_identity_ip_allowed(identity: Dict[str, Any], peer_ip: str) -> bool:
    """Enforces both Organization-level and User-level IP whitelists."""
    org_rule = identity.get("org_allowed_ips") or "*"
    if org_rule != "*" and not AuthManager.validate_ip_whitelist(peer_ip, org_rule):
        return False
    user_rule = identity.get("allowed_ips") or "*"
    if user_rule != "*" and not AuthManager.validate_ip_whitelist(peer_ip, user_rule):
        return False
    return True


def _ancestor_paths(org_vpath: str) -> List[str]:
    """Returns [org_vpath, parent, ..., '/'] ordered deepest-first."""
    norm = normalize_folder_path(org_vpath)
    parts = [p for p in norm.split("/") if p]
    paths = []
    for i in range(len(parts), 0, -1):
        paths.append("/" + "/".join(parts[:i]))
    paths.append("/")
    return paths


def evaluate_folder_permission(
    db,
    identity: Dict[str, Any],
    virtual_path: str,
    action: str,
) -> bool:
    """
    Evaluates effective permission for (identity, virtual_path, action).
    action: 'list' | 'read' | 'write' | 'delete' | 'mkdir' | 'rename'
    """
    base_key = _ACTION_TO_BASE_PERM.get(action)
    base_perms = identity.get("permissions") or {}
    if base_key and not base_perms.get(base_key, True):
        return False

    if identity.get("mode") != "org_user" or not hasattr(db, "orgs"):
        return True

    # Org Admins bypass folder ACL restrictions within their own org
    if identity.get("role") == "org_admin":
        return True

    org_id = identity.get("org_id")
    all_acls = db.orgs.list_folder_permissions(org_id)
    if not all_acls:
        return True

    # Translate user-relative virtual_path into Org-root virtual path
    home = normalize_folder_path(identity.get("home_dir") or "/")
    rel = normalize_folder_path(virtual_path)
    if home == "/":
        org_vpath = rel
    elif rel == "/":
        org_vpath = home
    else:
        org_vpath = posixpath.normpath(posixpath.join(home, rel.lstrip("/")))

    acl_col = _ACTION_TO_ACL_COL.get(action)
    if not acl_col:
        return True

    user_id = identity["id"]
    group_ids = set(db.orgs.get_user_group_ids(user_id))
    ancestors = _ancestor_paths(org_vpath)

    # Longest-prefix (deepest folder) ACL match wins
    for idx, candidate in enumerate(ancestors):
        is_exact = (idx == 0)
        matching_folder_acls = [
            a for a in all_acls
            if a["folder_path"] == candidate and (is_exact or bool(a.get("recursive", 1)))
        ]
        if not matching_folder_acls:
            continue

        # ACLs exist for this folder level -> user or one of their groups MUST grant the action
        for acl in matching_folder_acls:
            st = acl["subject_type"]
            sid = acl["subject_id"]
            if (st == "user" and sid == user_id) or (st == "group" and sid in group_ids):
                if bool(acl.get(acl_col, 0)):
                    return True
        return False

    # No ACL rules defined on this path or its ancestors -> allow per base permissions
    return True


def to_org_vpath(identity: Dict[str, Any], user_vpath: str) -> str:
    """Translates a user's virtual path (relative to home_dir) to the Org-root virtual path."""
    rel = normalize_folder_path(user_vpath)
    home = normalize_folder_path(identity.get("home_dir") or "/")
    if home == "/":
        return rel
    if rel == "/":
        return home
    return posixpath.normpath(posixpath.join(home, rel.lstrip("/")))


def refresh_identity(db, identity: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Live-refreshes org_user or legacy_tenant status & permissions from DB."""
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        login_str = f"{identity['org_slug']}/{identity['username']}"
        return resolve_identity(db, login_str)
    tenant = db.get_tenant_by_id(identity["id"])
    if not tenant:
        return None
    return resolve_identity(db, tenant["username"])


def list_identity_ssh_keys(db, identity: Dict[str, Any]) -> List[Dict[str, Any]]:
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        return db.orgs.list_org_ssh_public_keys(identity["id"])
    return db.list_ssh_public_keys(identity["id"])


def save_identity_file_metadata(db, identity: Dict[str, Any], user_vpath: str, size: int, sha256_hash: str):
    org_vpath = to_org_vpath(identity, user_vpath)
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        db.orgs.save_org_file_metadata(identity["vault_scope_id"], org_vpath, size, sha256_hash)
    else:
        db.save_file_metadata(identity["vault_scope_id"], org_vpath, size, sha256_hash)


def get_identity_file_metadata(db, identity: Dict[str, Any], user_vpath: str) -> Optional[Dict[str, Any]]:
    org_vpath = to_org_vpath(identity, user_vpath)
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        return db.orgs.get_org_file_metadata(identity["vault_scope_id"], org_vpath)
    return db.get_file_metadata(identity["vault_scope_id"], org_vpath)


def delete_identity_file_metadata(db, identity: Dict[str, Any], user_vpath: str):
    org_vpath = to_org_vpath(identity, user_vpath)
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        db.orgs.delete_org_file_metadata(identity["vault_scope_id"], org_vpath)
    else:
        db.delete_file_metadata(identity["vault_scope_id"], org_vpath)


def list_identity_files_metadata(db, identity: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        all_meta = db.orgs.list_org_files_metadata(identity["vault_scope_id"])
        home = normalize_folder_path(identity.get("home_dir") or "/")
        if home == "/":
            return all_meta
        prefix = home.rstrip("/") + "/"
        scoped: Dict[str, Dict[str, Any]] = {}
        for vp, row in all_meta.items():
            if vp.startswith(prefix):
                scoped["/" + vp[len(prefix):]] = row
        return scoped
    return db.list_tenant_files_metadata(identity["vault_scope_id"])


def resolve_org_slug_from_host(db, host_header: str) -> Optional[str]:
    """
    Files.com Custom Domain Routing:
    Maps an HTTP Host header (e.g. 'files.apollo.com') to an organization slug if configured.
    """
    if not host_header or not hasattr(db, "orgs"):
        return None
    org = db.orgs.get_organization_by_domain(host_header)
    if org and org.get("is_active"):
        return org["slug"]
    return None


def make_identity_usage_fn(db, identity: Dict[str, Any]):
    """Returns an O(1) indexed storage usage callback for multi-org vaults, or None for legacy filesystem walk."""
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        org_id = identity["vault_scope_id"]
        return lambda: db.orgs.get_org_used_bytes(org_id)
    return None


def get_identity_directory_metadata_map(db, identity: Dict[str, Any], user_dir_vpath: str) -> Dict[str, Dict[str, Any]]:
    """
    Directory-scoped B-tree metadata lookup for SFTP scandir().
    Avoids loading 500,000+ org files into memory when listing a single folder.
    """
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        org_dir = to_org_vpath(identity, user_dir_vpath)
        raw_map = db.orgs.get_org_directory_metadata_map(identity["vault_scope_id"], org_dir)
        home = normalize_folder_path(identity.get("home_dir") or "/")
        if home == "/":
            return raw_map
        prefix = home.rstrip("/") + "/"
        scoped: Dict[str, Dict[str, Any]] = {}
        for vp, row in raw_map.items():
            if vp.startswith(prefix):
                scoped["/" + vp[len(prefix):]] = row
        return scoped
    return db.get_all_file_metadata_map(identity["vault_scope_id"], user_dir_vpath)


def make_identity_existing_size_fn(db, identity: Dict[str, Any]):
    """Returns existing plaintext byte size callback matching make_identity_usage_fn for exact overwrite quota math."""
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        def _existing(user_vpath: str) -> int:
            meta = get_identity_file_metadata(db, identity, user_vpath)
            return int(meta["file_size_bytes"]) if meta else 0
        return _existing
    return None


def delete_identity_directory_metadata(db, identity: Dict[str, Any], user_dir_vpath: str):
    org_dir = to_org_vpath(identity, user_dir_vpath)
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        db.orgs.delete_org_directory_metadata(identity["vault_scope_id"], org_dir)
    else:
        db.delete_directory_metadata(identity["vault_scope_id"], org_dir)


def rename_identity_directory_metadata(db, identity: Dict[str, Any], old_user_dir: str, new_user_dir: str):
    old_org = to_org_vpath(identity, old_user_dir)
    new_org = to_org_vpath(identity, new_user_dir)
    if identity.get("mode") == "org_user" and hasattr(db, "orgs"):
        db.orgs.rename_org_directory_metadata(identity["vault_scope_id"], old_org, new_org)
    else:
        db.rename_directory_metadata(identity["vault_scope_id"], old_org, new_org)
