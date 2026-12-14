"""
OSI Secure SFTP Vault — Virtual File System (VFS) Jail
Enforces strict chroot sandboxing, path sanitization, and quota tracking.
Prevents directory traversal attacks (e.g. ../../) and manages virtual-to-physical path mapping.
"""

import os
import posixpath
from typing import Optional, Callable

class VFSJail:
    def __init__(
        self,
        vault_root: str,
        tenant_id: str,
        quota_bytes: int,
        home_dir: str = "/",
        usage_fn: Optional[Callable[[], int]] = None,
        existing_size_fn: Optional[Callable[[str], int]] = None,
    ):
        self.vault_root = os.path.abspath(vault_root)
        self.tenant_id = tenant_id
        self.quota_bytes = quota_bytes
        self.usage_fn = usage_fn
        self.existing_size_fn = existing_size_fn
        self.org_root = os.path.abspath(os.path.join(self.vault_root, tenant_id))
        os.makedirs(self.org_root, exist_ok=True)

        safe_home = self.sanitize_virtual_path(home_dir or "/")
        self.home_dir = safe_home
        if safe_home == "/":
            self.tenant_root = self.org_root
        else:
            rel_home = safe_home.lstrip("/")
            subroot = os.path.abspath(os.path.join(self.org_root, rel_home))
            if os.path.commonpath([self.org_root, subroot]) != self.org_root:
                raise PermissionError("Access Denied: Invalid home directory outside organization vault.")
            os.makedirs(subroot, exist_ok=True)
            self.tenant_root = subroot

    def sanitize_virtual_path(self, virtual_path: str) -> str:
        r"""
        Normalizes a path received from an SFTP client to a clean POSIX path relative to root.
        Examples:
          "/docs/../file.txt" -> "/file.txt"
          "..\..\Windows" -> "/"
          "/uploads/data.csv" -> "/uploads/data.csv"
        """
        if not virtual_path:
            return "/"
        # Strip null bytes safely and convert any backslashes to forward slashes
        clean = virtual_path.replace("\x00", "").replace("\\", "/")
        # Normalize POSIX path
        normalized = posixpath.normpath(clean)
        if not normalized.startswith("/"):
            normalized = "/" + normalized
        # If relative traversal attempted escaping root, collapse to root
        parts = [p for p in normalized.split("/") if p and p != "."]
        safe_parts = []
        for part in parts:
            if part == "..":
                if safe_parts:
                    safe_parts.pop()
            else:
                safe_parts.append(part)
        return "/" + "/".join(safe_parts)

    def resolve_physical_path(self, virtual_path: str, is_encrypted_file: bool = False) -> str:
        """
        Maps a safe virtual path to the actual filesystem path inside the tenant's isolated directory.
        Verifies that the target path does not escape the tenant's jail.
        """
        safe_vpath = self.sanitize_virtual_path(virtual_path)
        # Remove leading slash for local joining
        rel_path = safe_vpath.lstrip("/")
        
        physical_path = os.path.abspath(os.path.join(self.tenant_root, rel_path))
        
        # Security invariant: physical_path must start with tenant_root
        common = os.path.commonpath([self.tenant_root, physical_path])
        if common != self.tenant_root:
            raise PermissionError("Access Denied: Path traversal detected outside isolated tenant jail.")
        
        if is_encrypted_file:
            physical_path += ".osi"
            
        return physical_path

    def get_used_storage_bytes(self) -> int:
        """Calculates total bytes occupied by the tenant/organization (O(1) indexed DB sum when usage_fn provided)."""
        if self.usage_fn is not None:
            try:
                return max(0, int(self.usage_fn()))
            except Exception:
                pass
        total = 0
        root_dir = getattr(self, "org_root", self.tenant_root)
        if not os.path.exists(root_dir):
            return 0
        for dirpath, _, filenames in os.walk(root_dir):
            for f in filenames:
                fp = os.path.join(dirpath, f)
                try:
                    total += os.path.getsize(fp)
                except OSError:
                    pass
        return total

    def get_existing_file_disk_bytes(self, virtual_path: str) -> int:
        """Returns existing byte size occupied at virtual_path (matches usage_fn domain when provided)."""
        if not virtual_path:
            return 0
        if self.existing_size_fn is not None:
            try:
                return max(0, int(self.existing_size_fn(virtual_path)))
            except Exception:
                pass
        try:
            p_enc = self.resolve_physical_path(virtual_path, is_encrypted_file=True)
            p_raw = self.resolve_physical_path(virtual_path, is_encrypted_file=False)
            for p in (p_enc, p_raw):
                if os.path.exists(p) and os.path.isfile(p):
                    return os.path.getsize(p)
        except Exception:
            pass
        return 0

    def check_quota(self, incoming_bytes: int = 0, overwrite_vpath: Optional[str] = None) -> bool:
        """
        Returns True if the tenant has sufficient storage space remaining.
        If overwrite_vpath is provided and exists, subtracts its existing physical size before checking.
        """
        if self.quota_bytes <= 0:  # Unlimited
            return True
        used = self.get_used_storage_bytes()
        if overwrite_vpath:
            existing_size = self.get_existing_file_disk_bytes(overwrite_vpath)
            used = max(0, used - existing_size)
        return (used + incoming_bytes) <= self.quota_bytes
