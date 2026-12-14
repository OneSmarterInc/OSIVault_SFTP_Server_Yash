"""
OSI Secure SFTP Vault — Pluggable Storage Fabric Sync Bridge
Transparently synchronizes encrypted .osi objects between local cache/VFS paths
and external StorageBackend drivers (e.g. S3 / MinIO / Cloudflare R2).
When backend_name == 'local', every operation is a zero-overhead no-op.
"""

import os
import posixpath
from typing import Optional, Tuple
from .base import StorageBackend
from ..database.org_store import normalize_folder_path


class VaultStorageSync:
    """Bridges physical VFSJail paths with an active non-local StorageBackend cleanly."""

    def __init__(self, backend: Optional[StorageBackend], vault_root: str):
        self.backend = backend
        self.vault_root = os.path.abspath(vault_root)

    @property
    def enabled(self) -> bool:
        return bool(self.backend and getattr(self.backend, "backend_name", "local") != "local")

    def _map_to_backend(self, physical_path: str, scope_id: str) -> Optional[Tuple[str, bool]]:
        """Maps an absolute physical path inside vault_root/{scope_id} to (virtual_path, is_encrypted)."""
        if not self.enabled or not scope_id:
            return None
        scope_root = os.path.abspath(os.path.join(self.vault_root, scope_id))
        abs_target = os.path.abspath(physical_path)
        try:
            if os.path.commonpath([scope_root, abs_target]) != scope_root:
                return None
        except ValueError:
            return None

        rel = os.path.relpath(abs_target, scope_root).replace("\\", "/")
        if rel == ".":
            return "/", False
        is_enc = rel.endswith(".osi")
        vpath = normalize_folder_path("/" + (rel[:-4] if is_enc else rel))
        return vpath, is_enc

    def push_file(self, physical_path: str, scope_id: str):
        """Uploads a freshly encrypted local file to the external StorageBackend."""
        if not self.enabled or not os.path.isfile(physical_path):
            return
        mapped = self._map_to_backend(physical_path, scope_id)
        if not mapped or not self.backend:
            return
        vpath, is_enc = mapped
        with open(physical_path, "rb") as fh:
            self.backend.write_from_stream(scope_id, vpath, fh, encrypted=is_enc)

    def ensure_local_file(self, physical_path: str, scope_id: str) -> bool:
        """
        Ensures an encrypted file exists at physical_path by hydrating from StorageBackend if missing.
        Returns True if present locally (either already cached or hydrated cleanly).
        """
        if os.path.isfile(physical_path):
            return True
        if not self.enabled or not self.backend:
            return False
        mapped = self._map_to_backend(physical_path, scope_id)
        if not mapped:
            return False
        vpath, is_enc = mapped
        if not self.backend.exists(scope_id, vpath, encrypted=is_enc):
            return False

        os.makedirs(os.path.dirname(os.path.abspath(physical_path)), exist_ok=True)
        tmp_path = f"{physical_path}.sync_tmp"
        stream = self.backend.open_read_stream(scope_id, vpath, encrypted=is_enc)
        try:
            with open(tmp_path, "wb") as out_f:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    out_f.write(chunk)
            os.replace(tmp_path, physical_path)
            return True
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise
        finally:
            if hasattr(stream, "close"):
                stream.close()

    def hydrate_directory(self, scope_id: str, org_vpath_prefix: str = "/"):
        """Materializes remote directory objects from StorageBackend into local VFS cache for scandir/stat."""
        if not self.enabled or not self.backend:
            return
        prefix = normalize_folder_path(org_vpath_prefix)
        scope_root = os.path.abspath(os.path.join(self.vault_root, scope_id))
        for item in self.backend.list_objects(scope_id, prefix=prefix):
            vp = normalize_folder_path(item.get("virtual_path", "/"))
            if vp == "/":
                continue
            rel = vp.lstrip("/")
            phys_enc = os.path.abspath(os.path.join(scope_root, rel)) + ".osi"
            try:
                if os.path.commonpath([scope_root, phys_enc]) != scope_root:
                    continue
            except ValueError:
                continue
            if not os.path.isfile(phys_enc):
                try:
                    self.ensure_local_file(phys_enc, scope_id)
                except Exception:
                    pass

    def delete_file(self, physical_path: str, scope_id: str):
        """Deletes object from external StorageBackend if present."""
        if not self.enabled or not self.backend:
            return
        mapped = self._map_to_backend(physical_path, scope_id)
        if not mapped:
            return
        vpath, is_enc = mapped
        try:
            self.backend.delete(scope_id, vpath, encrypted=is_enc)
        except Exception:
            pass

    def rename_path(self, old_physical: str, new_physical: str, scope_id: str):
        """Mirrors a file rename inside the external StorageBackend."""
        if not self.enabled or not self.backend:
            return
        if os.path.isfile(new_physical):
            self.push_file(new_physical, scope_id)
        self.delete_file(old_physical, scope_id)


def resolve_vault_target(vfs, storage_sync: Optional[VaultStorageSync], vpath: str) -> Optional[str]:
    """Resolves an encrypted (.osi) or raw vault file cleanly, hydrating from external StorageBackend if needed."""
    physical_enc = vfs.resolve_physical_path(vpath, is_encrypted_file=True)
    if os.path.isfile(physical_enc):
        return physical_enc
    if storage_sync and storage_sync.enabled and storage_sync.ensure_local_file(physical_enc, vfs.tenant_id):
        return physical_enc
    physical_raw = vfs.resolve_physical_path(vpath, is_encrypted_file=False)
    if os.path.isfile(physical_raw):
        return physical_raw
    return None


def delete_vault_target(vfs, storage_sync: Optional[VaultStorageSync], vpath: str) -> bool:
    """Deletes a file from both local VFS cache and external StorageBackend cleanly."""
    physical_enc = vfs.resolve_physical_path(vpath, is_encrypted_file=True)
    physical_raw = vfs.resolve_physical_path(vpath, is_encrypted_file=False)
    removed = False
    for p in (physical_enc, physical_raw):
        if os.path.exists(p) and os.path.isfile(p):
            os.remove(p)
            removed = True
    if storage_sync and storage_sync.enabled:
        mapped = storage_sync._map_to_backend(physical_enc, vfs.tenant_id)
        if mapped and storage_sync.backend and storage_sync.backend.exists(vfs.tenant_id, mapped[0], encrypted=mapped[1]):
            storage_sync.delete_file(physical_enc, vfs.tenant_id)
            removed = True
    return removed

