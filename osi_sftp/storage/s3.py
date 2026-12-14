"""
S3 / MinIO / Cloudflare R2 Object Storage Backend (Files.com Bring-Your-Own-Storage Ready).
Requires 'boto3' when OSI_STORAGE_BACKEND=s3 is enabled.
"""

import io
import posixpath
from typing import BinaryIO, List, Dict, Any, Optional
from .base import StorageBackend
from ..database.org_store import normalize_folder_path


class S3VaultBackend(StorageBackend):
    backend_name = "s3"

    def __init__(
        self,
        bucket: str,
        prefix: str = "osi-vault",
        endpoint_url: Optional[str] = None,
        region_name: Optional[str] = None,
    ):
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError("boto3 is required for S3VaultBackend (pip install boto3)") from exc
        self.bucket = bucket
        self.prefix = prefix.strip("/")
        self.client = boto3.client("s3", endpoint_url=endpoint_url, region_name=region_name)

    def resolve_key(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> str:
        norm = normalize_folder_path(virtual_path).lstrip("/")
        if encrypted:
            norm += ".osi"
        parts = [p for p in (self.prefix, scope_id, norm) if p]
        return "/".join(parts)

    def exists(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> bool:
        key = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        try:
            self.client.head_object(Bucket=self.bucket, Key=key)
            return True
        except Exception:
            return False

    def write_from_stream(self, scope_id: str, virtual_path: str, stream: BinaryIO, encrypted: bool = True) -> int:
        key = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        if hasattr(stream, "seek") and hasattr(stream, "tell") and hasattr(self.client, "upload_fileobj"):
            try:
                cur = stream.tell()
                stream.seek(0, io.SEEK_END)
                size = stream.tell() - cur
                stream.seek(cur)
                self.client.upload_fileobj(stream, self.bucket, key)
                return int(size)
            except Exception:
                stream.seek(0)
        data = stream.read()
        self.client.put_object(Bucket=self.bucket, Key=key, Body=data)
        return len(data)

    def open_read_stream(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> BinaryIO:
        key = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        obj = self.client.get_object(Bucket=self.bucket, Key=key)
        return io.BytesIO(obj["Body"].read())

    def delete(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> bool:
        key = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        self.client.delete_object(Bucket=self.bucket, Key=key)
        return True

    def usage_bytes(self, scope_id: str) -> int:
        prefix = f"{self.prefix}/{scope_id}/" if self.prefix else f"{scope_id}/"
        total = 0
        paginator = self.client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=self.bucket, Prefix=prefix):
            for item in page.get("Contents", []):
                total += int(item.get("Size", 0))
        return total

    def list_objects(self, scope_id: str, prefix: str = "/") -> List[Dict[str, Any]]:
        norm_p = normalize_folder_path(prefix).lstrip("/")
        s3_prefix = "/".join(p for p in (self.prefix, scope_id, norm_p) if p)
        base_scope = f"{self.prefix}/{scope_id}/" if self.prefix else f"{scope_id}/"
        results: List[Dict[str, Any]] = []
        paginator = self.client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=self.bucket, Prefix=s3_prefix):
            for item in page.get("Contents", []):
                k = item["Key"]
                rel = k[len(base_scope):] if k.startswith(base_scope) else k
                vpath = "/" + (rel[:-4] if rel.endswith(".osi") else rel)
                results.append({"virtual_path": posixpath.normpath(vpath), "disk_bytes": int(item.get("Size", 0))})
        return results
