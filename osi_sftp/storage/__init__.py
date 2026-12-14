"""
OSI Secure SFTP Vault — Pluggable Storage Fabric
Provides unified StorageBackend abstraction for Local Vault and S3/MinIO object storage.
"""

import os
from .base import StorageBackend
from .local import LocalVaultBackend
from .sync import VaultStorageSync, resolve_vault_target, delete_vault_target


def get_storage_backend(vault_root: str) -> StorageBackend:
    """
    Factory returning configured StorageBackend.
    Defaults to LocalVaultBackend; set OSI_STORAGE_BACKEND=s3 for S3/MinIO/R2.
    """
    backend = (os.environ.get("OSI_STORAGE_BACKEND") or "local").strip().lower()
    if backend == "s3":
        from .s3 import S3VaultBackend
        return S3VaultBackend(
            bucket=os.environ["OSI_S3_BUCKET"],
            prefix=os.environ.get("OSI_S3_PREFIX", "osi-vault"),
            endpoint_url=os.environ.get("OSI_S3_ENDPOINT") or None,
            region_name=os.environ.get("OSI_S3_REGION") or None,
        )
    return LocalVaultBackend(vault_root=vault_root)


__all__ = [
    "StorageBackend",
    "LocalVaultBackend",
    "VaultStorageSync",
    "resolve_vault_target",
    "delete_vault_target",
    "get_storage_backend",
]
