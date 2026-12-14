"""
Local Filesystem Encrypted Vault Storage Backend.
"""

import os
import posixpath
import shutil
import tempfile
from typing import BinaryIO, List, Dict, Any
from .base import StorageBackend
from ..security.vfs import VFSJail


class LocalVaultBackend(StorageBackend):
    backend_name = "local"

    def __init__(self, vault_root: str):
        self.vault_root = os.path.abspath(vault_root)
        os.makedirs(self.vault_root, exist_ok=True)

    def resolve_key(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> str:
        vfs = VFSJail(self.vault_root, scope_id, 0)
        return vfs.resolve_physical_path(virtual_path, is_encrypted_file=encrypted)

    def exists(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> bool:
        p = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        return os.path.isfile(p)

    def write_from_stream(self, scope_id: str, virtual_path: str, stream: BinaryIO, encrypted: bool = True) -> int:
        dest = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".osi_tmp_", dir=os.path.dirname(dest))
        written = 0
        try:
            with os.fdopen(fd, "wb") as f:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    f.write(chunk)
                    written += len(chunk)
            os.replace(tmp_path, dest)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise
        return written

    def open_read_stream(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> BinaryIO:
        p = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        return open(p, "rb")

    def delete(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> bool:
        p = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        if os.path.isfile(p):
            os.remove(p)
            return True
        return False

    def usage_bytes(self, scope_id: str) -> int:
        vfs = VFSJail(self.vault_root, scope_id, 0)
        return vfs.get_used_storage_bytes()

    def list_objects(self, scope_id: str, prefix: str = "/") -> List[Dict[str, Any]]:
        vfs = VFSJail(self.vault_root, scope_id, 0)
        base_dir = vfs.resolve_physical_path(prefix, is_encrypted_file=False)
        if not os.path.isdir(base_dir):
            return []
        results: List[Dict[str, Any]] = []
        for dirpath, _, filenames in os.walk(base_dir):
            for name in filenames:
                if name.startswith(".osi_vault_tmp_") or name.startswith(".osi_tmp_"):
                    continue
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, vfs.org_root).replace("\\", "/")
                vpath = "/" + (rel[:-4] if rel.endswith(".osi") else rel)
                results.append({"virtual_path": posixpath.normpath(vpath), "disk_bytes": os.path.getsize(full)})
        return results
