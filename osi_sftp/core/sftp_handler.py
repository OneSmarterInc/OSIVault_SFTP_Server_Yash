"""
OSI Secure SFTP Vault — Enterprise SFTP Handler & Virtual Chroot Engine
Transparently intercepts SFTP operations to:
  1. Enforce strict virtual POSIX chroot per tenant (including realpath/pwd isolation)
  2. Disable unsafe host-OS primitives (symlink, link, readlink) & enforce jail on open56/lsetstat
  3. Re-validate live tenant status & granular permissions on every request (instant killswitch)
  4. Encrypt uploaded files on-the-fly with AES-256-GCM (v1 <= 4MB, chunked v2 > 4MB)
  5. Stream-decrypt stored files with O(1) random-access chunked seek (multi-GB low-RAM)
  6. Compute & record SHA-256 checksums + sync folder renames in SQLite metadata catalog
  7. Offload heavy crypto/disk/DB I/O to worker threads so asyncio event loop never freezes
  8. Batch scandir metadata queries (eliminates N+1 SQLite overhead)
  9. Enforce overwrite-aware tenant storage quotas & POSIX RFC semantics (mkdir, rmdir, posix_rename, truncate)
"""

import os
import io
import stat as stat_mod
import tempfile
import asyncio
import posixpath
import threading
import asyncssh
from typing import Optional, AsyncIterator, Dict, Any, Tuple
from asyncssh import (
    SFTPAttrs, SFTPVFSAttrs, SFTPName, SFTPNoSuchFile, SFTPPermissionDenied,
    SFTPQuotaExceeded, SFTPFileAlreadyExists, SFTPOpUnsupported, SFTPFailure,
    SFTPDirNotEmpty, SFTPFileIsADirectory, SFTPNotADirectory,
    FXF_READ, FXF_WRITE, FXF_APPEND, FXF_CREAT, FXF_TRUNC, FXF_EXCL,
    FXF_ACCESS_DISPOSITION, FXF_CREATE_NEW, FXF_CREATE_TRUNCATE,
    FXF_OPEN_OR_CREATE, FXF_TRUNCATE_EXISTING, FXF_APPEND_DATA,
    ACE4_READ_DATA, ACE4_WRITE_DATA, ACE4_APPEND_DATA
)
from .webhooks import WebhookDispatcher
from .plans import is_plan_expired
from .identity import (
    resolve_identity,
    refresh_identity,
    evaluate_folder_permission,
    save_identity_file_metadata,
    get_identity_file_metadata,
    delete_identity_file_metadata,
    delete_identity_directory_metadata,
    rename_identity_directory_metadata,
    list_identity_files_metadata,
    get_identity_directory_metadata_map,
    make_identity_usage_fn,
    make_identity_existing_size_fn,
    to_org_vpath,
)
from .automations import AutomationEngine


class _VaultWriteHandle:
    """Memory-safe spooled handle for incoming uploads/modifications; spills to disk if > 2 MB (configurable)."""

    _SPOOL_MAX_RAM = int(os.environ.get("OSI_UPLOAD_RAM_SPOOL_BYTES", str(2 * 1024 * 1024)))

    def __init__(self, vfs, crypto_engine, tenant: Dict[str, Any], virtual_path: str, db, peer_ip: str, is_append: bool = False):
        self.vfs = vfs
        self.crypto = crypto_engine
        self.tenant = tenant
        self.tenant_id = tenant["id"]
        self.scope_id = tenant.get("vault_scope_id") or tenant["id"]
        self.org_id = tenant.get("org_id") or ""
        self.virtual_path = virtual_path
        self.db = db
        self.peer_ip = peer_ip
        self.is_append = is_append
        self.spool = tempfile.SpooledTemporaryFile(max_size=self._SPOOL_MAX_RAM, mode="w+b")
        self.total_written = 0
        self.closed = False
        self._lock = threading.Lock()

    def write_at(self, offset: int, data: bytes) -> int:
        """Atomically seeks and writes under _lock so concurrent pipelined writes cannot corrupt offsets."""
        with self._lock:
            if self.is_append:
                self.spool.seek(0, io.SEEK_END)
            else:
                self.spool.seek(max(0, offset), io.SEEK_SET)
            n = self.spool.write(data)
            self.total_written = max(self.total_written, self.spool.tell())
            return n

    def read_at(self, offset: int, size: int) -> bytes:
        with self._lock:
            self.spool.seek(max(0, offset), io.SEEK_SET)
            return self.spool.read(size)

    def write(self, data: bytes) -> int:
        with self._lock:
            if self.is_append:
                self.spool.seek(0, io.SEEK_END)
            n = self.spool.write(data)
            self.total_written = max(self.total_written, self.spool.tell())
            return n

    def read(self, size: int) -> bytes:
        with self._lock:
            return self.spool.read(size)

    def seek(self, offset: int, whence: int = 0):
        with self._lock:
            return self.spool.seek(offset, whence)

    def truncate(self, size: int):
        with self._lock:
            self.spool.truncate(size)
            self.spool.seek(0, io.SEEK_END)
            self.total_written = self.spool.tell()

    def flush(self):
        with self._lock:
            self.spool.flush()

    def get_attrs(self) -> SFTPAttrs:
        return SFTPAttrs(size=self.total_written, permissions=stat_mod.S_IFREG | 0o644)

    def finalize_sync(self) -> Tuple[int, str, Optional[str]]:
        """
        Thread-safe synchronous commit executed in worker thread.
        Returns (plaintext_size, sha256_hash, webhook_url).
        """
        with self._lock:
            if self.closed:
                return 0, "", None
            self.closed = True

            try:
                # Re-verify active state & permission right before commit
                if self.db:
                    fresh = refresh_identity(self.db, self.tenant)
                    if not fresh or not fresh.get("is_active"):
                        raise SFTPPermissionDenied("Account suspended or deactivated.")
                    if not evaluate_folder_permission(self.db, fresh, self.virtual_path, "write"):
                        raise SFTPPermissionDenied("Permission Denied: File uploads disabled for this folder/account.")
                    self.tenant = fresh
                    self.vfs.quota_bytes = fresh.get("quota_bytes", self.vfs.quota_bytes)

                self.spool.seek(0, io.SEEK_END)
                actual_size = self.spool.tell()

                # Overwrite-aware storage quota validation
                if not self.vfs.check_quota(actual_size, overwrite_vpath=self.virtual_path):
                    raise SFTPQuotaExceeded("Storage quota exceeded for this account.")

                physical_file = self.vfs.resolve_physical_path(self.virtual_path, is_encrypted_file=True)
                os.makedirs(os.path.dirname(physical_file), exist_ok=True)

                # Stream encrypt atomically (v1 <= 4MB, chunked v2 > 4MB)
                plaintext_size, sha256_hash = self.crypto.encrypt_file_stream(
                    self.spool,
                    physical_file,
                    self.scope_id,
                    total_bytes_hint=actual_size
                )

                # Clean up any legacy unencrypted copy at exact same path if present
                legacy_raw = self.vfs.resolve_physical_path(self.virtual_path, is_encrypted_file=False)
                if legacy_raw != physical_file and os.path.exists(legacy_raw) and os.path.isfile(legacy_raw):
                    try:
                        os.remove(legacy_raw)
                    except Exception:
                        pass

                if self.db:
                    save_identity_file_metadata(self.db, self.tenant, self.virtual_path, plaintext_size, sha256_hash)
                    self.db.log_event(
                        action="FILE_UPLOAD",
                        tenant_id=self.tenant_id,
                        ip_address=self.peer_ip,
                        details=f"Uploaded '{to_org_vpath(self.tenant, self.virtual_path)}' ({plaintext_size} bytes, SHA-256: {sha256_hash[:12]}...)",
                        org_id=self.org_id,
                    )

                return plaintext_size, sha256_hash, self.tenant.get("webhook_url")
            finally:
                try:
                    self.spool.close()
                except Exception:
                    pass


class _VaultReadHandle:
    """Streaming, seekable handle for downloading encrypted files with bounded RAM."""

    def __init__(self, reader, virtual_path: str, db, tenant: Dict[str, Any], peer_ip: str):
        self.reader = reader
        self.total_size = reader.total_size
        self.virtual_path = virtual_path
        self.db = db
        self.tenant = tenant
        self.tenant_id = tenant["id"]
        self.peer_ip = peer_ip
        self.closed = False
        self._lock = threading.Lock()

    def read_at(self, offset: int, size: int) -> bytes:
        with self._lock:
            self.reader.seek(offset)
            return self.reader.read(size)

    def read(self, size: int) -> bytes:
        with self._lock:
            return self.reader.read(size)

    def seek(self, offset: int, whence: int = 0):
        with self._lock:
            return self.reader.seek(offset, whence)

    def flush(self):
        pass

    def get_attrs(self) -> SFTPAttrs:
        return SFTPAttrs(size=self.total_size, permissions=stat_mod.S_IFREG | 0o644)

    def finalize_sync(self) -> Optional[str]:
        with self._lock:
            if self.closed:
                return None
            self.closed = True
            try:
                self.reader.close()
            except Exception:
                pass
            if self.db:
                self.db.log_event(
                    action="FILE_DOWNLOAD",
                    tenant_id=self.tenant_id,
                    ip_address=self.peer_ip,
                    details=f"Downloaded '{to_org_vpath(self.tenant, self.virtual_path)}' ({self.total_size} bytes)",
                    org_id=self.tenant.get("org_id") or "",
                )
            return self.tenant.get("webhook_url")


class VaultSFTPServer(asyncssh.SFTPServer):
    def __init__(self, chan, crypto_engine, db_manager, vault_root: str):
        super().__init__(chan, chroot=None)
        self.crypto = crypto_engine
        self.db = db_manager
        self.vault_root = vault_root

        conn = chan.get_connection()
        username = conn.get_extra_info("username") or ""
        peer = conn.get_extra_info("peername")
        self.peer_ip = peer[0] if peer else "127.0.0.1"

        self.tenant = resolve_identity(self.db, username)
        if not self.tenant or not self.tenant.get("is_active"):
            raise SFTPPermissionDenied("Account session invalid or deactivated.")

        self.scope_id = self.tenant.get("vault_scope_id") or self.tenant["id"]
        self.org_id = self.tenant.get("org_id") or ""
        self.permissions = self.tenant.get("permissions") or {}

        from ..security.vfs import VFSJail
        self.vfs = VFSJail(
            vault_root=self.vault_root,
            tenant_id=self.scope_id,
            quota_bytes=self.tenant.get("quota_bytes", 5 * 1024 * 1024 * 1024),
            home_dir=self.tenant.get("home_dir", "/"),
            usage_fn=make_identity_usage_fn(self.db, self.tenant),
            existing_size_fn=make_identity_existing_size_fn(self.db, self.tenant),
        )

    def _refresh_tenant(self) -> Dict[str, Any]:
        """Re-fetches tenant/org-user status and RBAC policies live so admin killswitch & rule edits take effect immediately."""
        fresh = refresh_identity(self.db, self.tenant)
        if not fresh or not fresh.get("is_active"):
            raise SFTPPermissionDenied("Account suspended or deactivated.")
        if is_plan_expired(fresh.get("plan_expires_at")):
            raise SFTPPermissionDenied("Subscription plan expired.")
        self.tenant = fresh
        self.scope_id = fresh.get("vault_scope_id") or fresh["id"]
        self.org_id = fresh.get("org_id") or ""
        self.permissions = fresh.get("permissions") or {}
        self.vfs.quota_bytes = fresh.get("quota_bytes", 5 * 1024 * 1024 * 1024)
        return fresh

    def _resolve_existing_file(self, vpath: str) -> Optional[str]:
        """Returns physical path of an existing encrypted (.osi) or legacy raw file, or None."""
        physical_enc = self.vfs.resolve_physical_path(vpath, is_encrypted_file=True)
        if os.path.exists(physical_enc) and os.path.isfile(physical_enc):
            return physical_enc
        physical_raw = self.vfs.resolve_physical_path(vpath, is_encrypted_file=False)
        if os.path.exists(physical_raw) and os.path.isfile(physical_raw):
            return physical_raw
        return None

    def _decode_path(self, path: bytes) -> str:
        clean = path.decode("utf-8", errors="replace")
        return self.vfs.sanitize_virtual_path(clean)

    # --- Strict Virtual Chroot Path Canonicalization ---
    def realpath(self, path: bytes) -> bytes:
        vpath = self._decode_path(path)
        return vpath.encode("utf-8")

    # --- Lock Down Unsafe Host-OS Primitives ---
    def symlink(self, oldpath: bytes, newpath: bytes):
        raise SFTPOpUnsupported("Symbolic links are disabled in zero-trust vault.")

    def link(self, oldpath: bytes, newpath: bytes):
        raise SFTPOpUnsupported("Hard links are disabled in zero-trust vault.")

    def readlink(self, path: bytes):
        raise SFTPOpUnsupported("Symbolic links are not supported in zero-trust vault.")

    async def lsetstat(self, path: bytes, attrs: SFTPAttrs):
        return await self.setstat(path, attrs)

    async def open56(self, path: bytes, desired_access: int, flags: int, attrs: SFTPAttrs):
        """Routes SFTPv5/v6 open56 cleanly through AES-256-GCM encrypted open()."""
        pflags = 0
        if desired_access & ACE4_READ_DATA:
            pflags |= FXF_READ
        if desired_access & (ACE4_WRITE_DATA | ACE4_APPEND_DATA):
            pflags |= FXF_WRITE

        disp = flags & FXF_ACCESS_DISPOSITION
        if disp == FXF_CREATE_NEW:
            pflags |= FXF_WRITE | FXF_CREAT | FXF_EXCL
        elif disp == FXF_CREATE_TRUNCATE:
            pflags |= FXF_WRITE | FXF_CREAT | FXF_TRUNC
        elif disp == FXF_OPEN_OR_CREATE:
            pflags |= FXF_WRITE | FXF_CREAT
        elif disp == FXF_TRUNCATE_EXISTING:
            pflags |= FXF_WRITE | FXF_TRUNC

        if (desired_access & ACE4_APPEND_DATA) or (flags & FXF_APPEND_DATA):
            pflags |= FXF_WRITE | FXF_APPEND

        return await self.open(path, pflags, attrs)

    async def open(self, path: bytes, pflags: int, attrs: SFTPAttrs):
        self._refresh_tenant()
        vpath = self._decode_path(path)

        # Write / Creation / Truncate / Append Modes
        if pflags & (FXF_WRITE | FXF_CREAT | FXF_TRUNC | FXF_APPEND):
            if not evaluate_folder_permission(self.db, self.tenant, vpath, "write"):
                raise SFTPPermissionDenied("Permission Denied: File uploads disabled for this folder/account.")

            physical_enc = self.vfs.resolve_physical_path(vpath, is_encrypted_file=True)
            physical_raw = self.vfs.resolve_physical_path(vpath, is_encrypted_file=False)

            if os.path.exists(physical_raw) and os.path.isdir(physical_raw):
                raise SFTPFileIsADirectory(f"Target path is a directory: {vpath}")

            # Verify parent directory exists (POSIX rule)
            parent_dir = os.path.dirname(physical_enc)
            if not os.path.exists(parent_dir) or not os.path.isdir(parent_dir):
                raise SFTPNoSuchFile(f"Parent directory does not exist for: {vpath}")

            exists = (os.path.exists(physical_enc) and os.path.isfile(physical_enc)) or \
                     (os.path.exists(physical_raw) and os.path.isfile(physical_raw))

            if not exists and not (pflags & FXF_CREAT):
                raise SFTPNoSuchFile(f"File not found: {vpath}")

            if (pflags & (FXF_CREAT | FXF_EXCL)) == (FXF_CREAT | FXF_EXCL) and exists:
                raise SFTPFileAlreadyExists(f"File already exists: {vpath}")

            is_append = bool(pflags & FXF_APPEND)
            handle = _VaultWriteHandle(
                vfs=self.vfs,
                crypto_engine=self.crypto,
                tenant=self.tenant,
                virtual_path=vpath,
                db=self.db,
                peer_ip=self.peer_ip,
                is_append=is_append
            )

            # Pre-load existing content when modifying/appending without truncation
            if not (pflags & FXF_TRUNC) and exists:
                target_file = physical_enc if os.path.exists(physical_enc) else physical_raw
                def _preload():
                    for chunk in self.crypto.iter_decrypted_chunks(target_file, self.scope_id):
                        handle.spool.write(chunk)
                    handle.spool.seek(0, io.SEEK_END)
                    handle.total_written = handle.spool.tell()
                    if is_append:
                        handle.spool.seek(0, io.SEEK_END)
                    else:
                        handle.spool.seek(0, io.SEEK_SET)
                try:
                    await asyncio.to_thread(_preload)
                except Exception as e:
                    handle.spool.close()
                    raise SFTPPermissionDenied(f"Cryptographic verification failed for '{vpath}': {e}")

            return handle

        # Read / Download Mode
        if not evaluate_folder_permission(self.db, self.tenant, vpath, "read"):
            raise SFTPPermissionDenied("Permission Denied: File downloads disabled for this folder/account.")

        physical_enc = self.vfs.resolve_physical_path(vpath, is_encrypted_file=True)
        physical_raw = self.vfs.resolve_physical_path(vpath, is_encrypted_file=False)

        if os.path.exists(physical_raw) and os.path.isdir(physical_raw):
            raise SFTPFileIsADirectory(f"Cannot open directory as file: {vpath}")

        target = physical_enc if (os.path.exists(physical_enc) and os.path.isfile(physical_enc)) else \
                 (physical_raw if (os.path.exists(physical_raw) and os.path.isfile(physical_raw)) else None)

        if not target:
            raise SFTPNoSuchFile(f"File not found: {vpath}")

        try:
            reader = await asyncio.to_thread(self.crypto.open_decrypted_reader, target, self.scope_id)
        except Exception as e:
            raise SFTPPermissionDenied(f"Cryptographic verification failed for '{vpath}': {str(e)}")

        return _VaultReadHandle(
            reader=reader,
            virtual_path=vpath,
            db=self.db,
            tenant=self.tenant,
            peer_ip=self.peer_ip
        )

    async def read(self, file_obj: object, offset: int, size: int) -> bytes:
        if hasattr(file_obj, "read_at"):
            return await asyncio.to_thread(file_obj.read_at, offset, size)
        def _do_read():
            file_obj.seek(offset)
            return file_obj.read(size)
        return await asyncio.to_thread(_do_read)

    async def write(self, file_obj: object, offset: int, data: bytes) -> int:
        if hasattr(file_obj, "write_at"):
            return await asyncio.to_thread(file_obj.write_at, offset, data)
        def _do_write():
            if getattr(file_obj, "is_append", False):
                file_obj.seek(0, io.SEEK_END)
            else:
                file_obj.seek(offset)
            return file_obj.write(data)
        return await asyncio.to_thread(_do_write)

    async def close(self, file_obj: object) -> None:
        if isinstance(file_obj, _VaultWriteHandle):
            plaintext_size, sha256_hash, webhook_url = await asyncio.to_thread(file_obj.finalize_sync)
            if sha256_hash and file_obj.org_id:
                await asyncio.to_thread(
                    AutomationEngine.run_upload_automations_sync,
                    self.db,
                    self.crypto,
                    self.vault_root,
                    file_obj.org_id,
                    to_org_vpath(file_obj.tenant, file_obj.virtual_path),
                    plaintext_size,
                    sha256_hash,
                    file_obj.peer_ip,
                )
            if webhook_url and sha256_hash:
                asyncio.create_task(
                    WebhookDispatcher.dispatch(
                        webhook_url=webhook_url,
                        event_name="FILE_UPLOADED",
                        tenant_info=file_obj.tenant,
                        file_info={
                            "virtual_path": file_obj.virtual_path,
                            "size_bytes": plaintext_size,
                            "sha256": sha256_hash
                        },
                        client_ip=file_obj.peer_ip
                    )
                )
        elif isinstance(file_obj, _VaultReadHandle):
            webhook_url = await asyncio.to_thread(file_obj.finalize_sync)
            if webhook_url:
                asyncio.create_task(
                    WebhookDispatcher.dispatch(
                        webhook_url=webhook_url,
                        event_name="FILE_DOWNLOADED",
                        tenant_info=file_obj.tenant,
                        file_info={
                            "virtual_path": file_obj.virtual_path,
                            "size_bytes": file_obj.total_size
                        },
                        client_ip=file_obj.peer_ip
                    )
                )
        elif hasattr(file_obj, "close"):
            file_obj.close()
        return None

    def fstat(self, file_obj: object):
        if hasattr(file_obj, "get_attrs"):
            return file_obj.get_attrs()
        return SFTPAttrs(size=getattr(file_obj, "total_size", 0), permissions=stat_mod.S_IFREG | 0o644)

    def fsync(self, file_obj: object):
        if hasattr(file_obj, "flush"):
            file_obj.flush()
        return None

    async def setstat(self, path: bytes, attrs: SFTPAttrs):
        self._refresh_tenant()
        vpath = self._decode_path(path)
        physical_enc = self.vfs.resolve_physical_path(vpath, is_encrypted_file=True)
        physical_raw = self.vfs.resolve_physical_path(vpath, is_encrypted_file=False)
        target = physical_enc if os.path.exists(physical_enc) else (physical_raw if os.path.exists(physical_raw) else None)

        if not target:
            raise SFTPNoSuchFile(f"No such file or directory: {vpath}")

        # Handle SFTP truncate / resize via attrs.size
        if attrs.size is not None and os.path.isfile(target):
            if not evaluate_folder_permission(self.db, self.tenant, vpath, "write"):
                raise SFTPPermissionDenied("Permission Denied: File modification disabled for this folder/account.")
            new_size = max(0, int(attrs.size))

            def _do_truncate():
                spool = tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024, mode="w+b")
                try:
                    for chunk in self.crypto.iter_decrypted_chunks(target, self.scope_id):
                        spool.write(chunk)
                    spool.truncate(new_size)
                    spool.seek(0, io.SEEK_END)
                    final_sz = spool.tell()
                    if not self.vfs.check_quota(final_sz, overwrite_vpath=vpath):
                        raise SFTPQuotaExceeded("Storage quota exceeded during truncate.")
                    dest_enc = self.vfs.resolve_physical_path(vpath, is_encrypted_file=True)
                    plain_sz, sha_hex = self.crypto.encrypt_file_stream(
                        spool, dest_enc, self.scope_id, total_bytes_hint=final_sz
                    )
                    if self.db:
                        save_identity_file_metadata(self.db, self.tenant, vpath, plain_sz, sha_hex)
                finally:
                    spool.close()

            try:
                await asyncio.to_thread(_do_truncate)
            except SFTPQuotaExceeded:
                raise
            except Exception as e:
                raise SFTPPermissionDenied(f"Truncate failed: {e}")

            # Refresh target in case it moved to .osi
            target = physical_enc if os.path.exists(physical_enc) else target

        if target and (attrs.atime is not None or attrs.mtime is not None):
            try:
                st = os.stat(target)
                atime = attrs.atime if attrs.atime is not None else st.st_atime
                mtime = attrs.mtime if attrs.mtime is not None else st.st_mtime
                os.utime(target, (atime, mtime))
            except Exception:
                pass
        return None

    async def fsetstat(self, file_obj: object, attrs: SFTPAttrs):
        self._refresh_tenant()
        if attrs.size is not None and isinstance(file_obj, _VaultWriteHandle):
            if not self.permissions.get("upload", True):
                raise SFTPPermissionDenied("Permission Denied: File modification disabled.")
            await asyncio.to_thread(file_obj.truncate, max(0, int(attrs.size)))
        return None

    def statvfs(self, path: bytes):
        """Returns virtual filesystem quota attributes for FileZilla & WinSCP space meter."""
        self._refresh_tenant()
        bsize = 4096
        total_quota = self.vfs.quota_bytes if self.vfs.quota_bytes > 0 else (100 * 1024 * 1024 * 1024)
        used_bytes = self.vfs.get_used_storage_bytes()
        free_bytes = max(0, total_quota - used_bytes)

        return SFTPVFSAttrs(
            bsize=bsize,
            frsize=bsize,
            blocks=total_quota // bsize,
            bfree=free_bytes // bsize,
            bavail=free_bytes // bsize,
            files=1000000,
            ffree=1000000,
            favail=1000000,
            namemax=255
        )

    def fstatvfs(self, file_obj: object):
        return self.statvfs(b"/")

    def _build_posix_attrs(self, st, is_dir: bool, override_size: Optional[int] = None) -> SFTPAttrs:
        perms = (stat_mod.S_IFDIR | 0o755) if is_dir else (stat_mod.S_IFREG | 0o644)
        sz = 0 if is_dir else (override_size if override_size is not None else st.st_size)
        return SFTPAttrs(
            size=sz,
            uid=0,
            gid=0,
            permissions=perms,
            atime=int(st.st_atime),
            mtime=int(st.st_mtime),
            nlink=2 if is_dir else 1
        )

    def stat(self, path: bytes):
        self._refresh_tenant()
        vpath = self._decode_path(path)
        if vpath in ("/", "."):
            return self._build_posix_attrs(os.stat(self.vfs.tenant_root), is_dir=True)

        physical_enc = self.vfs.resolve_physical_path(vpath, is_encrypted_file=True)
        physical_raw = self.vfs.resolve_physical_path(vpath, is_encrypted_file=False)

        if os.path.exists(physical_raw) and os.path.isdir(physical_raw):
            return self._build_posix_attrs(os.stat(physical_raw), is_dir=True)

        target = physical_enc if os.path.exists(physical_enc) else (physical_raw if os.path.exists(physical_raw) else None)
        if not target:
            raise SFTPNoSuchFile(f"No such file or directory: {vpath}")

        st = os.stat(target)
        meta = get_identity_file_metadata(self.db, self.tenant, vpath)
        plain_size = meta["file_size_bytes"] if meta else st.st_size
        return self._build_posix_attrs(st, is_dir=False, override_size=plain_size)

    def lstat(self, path: bytes):
        return self.stat(path)

    async def scandir(self, path: bytes) -> AsyncIterator[SFTPName]:
        self._refresh_tenant()
        vpath = self._decode_path(path)
        if not evaluate_folder_permission(self.db, self.tenant, vpath, "list"):
            raise SFTPPermissionDenied(f"Permission Denied: Directory listing disabled for '{vpath}'.")
        physical_dir = self.vfs.resolve_physical_path(vpath, is_encrypted_file=False)

        if not os.path.exists(physical_dir):
            raise SFTPNoSuchFile(f"Directory not found: {vpath}")
        if not os.path.isdir(physical_dir):
            raise SFTPNotADirectory(f"Path is not a directory: {vpath}")

        dir_st = os.stat(physical_dir)
        dot_attrs = self._build_posix_attrs(dir_st, is_dir=True)
        for dot in (b".", b".."):
            yield SFTPName(dot, attrs=dot_attrs)

        # Single directory-scoped B-tree query eliminates N+1 & full-org scan bottlenecks
        meta_map = await asyncio.to_thread(get_identity_directory_metadata_map, self.db, self.tenant, vpath)

        with os.scandir(physical_dir) as entries:
            for entry in entries:
                # Never expose internal atomic staging files
                if entry.name.startswith(".osi_vault_tmp_") and entry.name.endswith(".osi"):
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                display_name = entry.name
                if not is_dir and display_name.endswith(".osi"):
                    display_name = display_name[:-4]

                item_vpath = posixpath.join(vpath, display_name)
                if not evaluate_folder_permission(self.db, self.tenant, item_vpath, "list"):
                    continue
                st = entry.stat(follow_symlinks=False)
                meta = meta_map.get(item_vpath)
                override_size = meta["file_size_bytes"] if (meta and not is_dir) else None
                attrs = self._build_posix_attrs(st, is_dir=is_dir, override_size=override_size)

                yield SFTPName(display_name.encode("utf-8"), attrs=attrs)

    async def remove(self, path: bytes):
        self._refresh_tenant()
        vpath = self._decode_path(path)
        if not evaluate_folder_permission(self.db, self.tenant, vpath, "delete"):
            raise SFTPPermissionDenied("Permission Denied: File deletion disabled for this folder/account.")

        physical_enc = self.vfs.resolve_physical_path(vpath, is_encrypted_file=True)
        physical_raw = self.vfs.resolve_physical_path(vpath, is_encrypted_file=False)

        if os.path.exists(physical_raw) and os.path.isdir(physical_raw):
            raise SFTPFileIsADirectory(f"Cannot remove directory with remove(); use rmdir(): {vpath}")

        removed = False
        for p in (physical_enc, physical_raw):
            if os.path.exists(p) and os.path.isfile(p):
                os.remove(p)
                removed = True

        if not removed:
            raise SFTPNoSuchFile(f"Cannot remove file: '{vpath}' does not exist.")

        if self.db:
            delete_identity_file_metadata(self.db, self.tenant, vpath)
            self.db.log_event(
                action="FILE_DELETE",
                tenant_id=self.tenant["id"],
                ip_address=self.peer_ip,
                details=f"Deleted file '{to_org_vpath(self.tenant, vpath)}'",
                org_id=self.org_id,
            )

        webhook_url = self.tenant.get("webhook_url")
        if webhook_url:
            asyncio.create_task(
                WebhookDispatcher.dispatch(
                    webhook_url=webhook_url,
                    event_name="FILE_DELETED",
                    tenant_info=self.tenant,
                    file_info={"virtual_path": vpath},
                    client_ip=self.peer_ip
                )
            )

    def mkdir(self, path: bytes, attrs: SFTPAttrs):
        self._refresh_tenant()
        vpath = self._decode_path(path)
        if not evaluate_folder_permission(self.db, self.tenant, vpath, "mkdir"):
            raise SFTPPermissionDenied("Permission Denied: Directory creation disabled for this folder/account.")
        if vpath == "/":
            raise SFTPFileAlreadyExists("Root directory already exists.")

        physical_dir = self.vfs.resolve_physical_path(vpath, is_encrypted_file=False)
        physical_enc = self.vfs.resolve_physical_path(vpath, is_encrypted_file=True)
        if os.path.exists(physical_dir) or os.path.exists(physical_enc):
            raise SFTPFileAlreadyExists(f"Path already exists: {vpath}")

        parent_dir = os.path.dirname(physical_dir)
        if not os.path.exists(parent_dir) or not os.path.isdir(parent_dir):
            raise SFTPNoSuchFile(f"Parent directory does not exist for: {vpath}")

        os.mkdir(physical_dir)
        if self.db:
            self.db.log_event("DIR_CREATE", self.tenant["id"], self.peer_ip, f"Created directory '{to_org_vpath(self.tenant, vpath)}'", org_id=self.org_id)

    def rmdir(self, path: bytes):
        self._refresh_tenant()
        vpath = self._decode_path(path)
        if not evaluate_folder_permission(self.db, self.tenant, vpath, "delete"):
            raise SFTPPermissionDenied("Permission Denied: Directory deletion disabled for this folder/account.")
        if vpath == "/":
            raise SFTPPermissionDenied("Cannot remove root directory.")

        physical_dir = self.vfs.resolve_physical_path(vpath, is_encrypted_file=False)
        if not os.path.exists(physical_dir):
            raise SFTPNoSuchFile(f"Directory not found: {vpath}")
        if not os.path.isdir(physical_dir):
            raise SFTPNotADirectory(f"Path is not a directory: {vpath}")

        try:
            os.rmdir(physical_dir)
        except OSError:
            raise SFTPDirNotEmpty(f"Directory not empty: {vpath}")

        if self.db:
            delete_identity_directory_metadata(self.db, self.tenant, vpath)
            self.db.log_event("DIR_DELETE", self.tenant["id"], self.peer_ip, f"Removed directory '{to_org_vpath(self.tenant, vpath)}'", org_id=self.org_id)

    def _do_rename(self, oldpath: bytes, newpath: bytes, overwrite: bool = False):
        self._refresh_tenant()
        v_old = self._decode_path(oldpath)
        v_new = self._decode_path(newpath)
        if not evaluate_folder_permission(self.db, self.tenant, v_old, "rename") or not evaluate_folder_permission(self.db, self.tenant, v_new, "write"):
            raise SFTPPermissionDenied("Permission Denied: File rename disabled for this folder/account.")

        if v_old == "/":
            raise SFTPPermissionDenied("Cannot rename root directory.")
        if v_old == v_new:
            return

        p_enc_old = self.vfs.resolve_physical_path(v_old, is_encrypted_file=True)
        p_raw_old = self.vfs.resolve_physical_path(v_old, is_encrypted_file=False)

        # Case 1: Source is a directory
        if os.path.exists(p_raw_old) and os.path.isdir(p_raw_old):
            old_prefix = v_old.rstrip("/")
            if v_new.startswith(old_prefix + "/"):
                raise SFTPFailure(f"Cannot move directory '{v_old}' into its own subdirectory '{v_new}'.")
            dst_dir = self.vfs.resolve_physical_path(v_new, is_encrypted_file=False)
            dst_enc_conflict = self.vfs.resolve_physical_path(v_new, is_encrypted_file=True)
            if os.path.exists(dst_enc_conflict):
                raise SFTPFailure(f"Destination collides with existing file: {v_new}")
            parent_dst = os.path.dirname(dst_dir)
            if not os.path.exists(parent_dst) or not os.path.isdir(parent_dst):
                raise SFTPNoSuchFile(f"Destination parent directory does not exist: {v_new}")

            if os.path.exists(dst_dir):
                if not overwrite or not os.path.isdir(dst_dir):
                    raise SFTPFileAlreadyExists(f"Destination already exists: {v_new}")
                try:
                    os.rmdir(dst_dir)  # POSIX: only overwrite if target dir is empty
                except OSError:
                    raise SFTPDirNotEmpty(f"Destination directory not empty: {v_new}")

            os.rename(p_raw_old, dst_dir)
            if self.db:
                rename_identity_directory_metadata(self.db, self.tenant, v_old, v_new)
                self.db.log_event("DIR_RENAME", self.tenant["id"], self.peer_ip, f"Renamed directory '{to_org_vpath(self.tenant, v_old)}' to '{to_org_vpath(self.tenant, v_new)}'", org_id=self.org_id)
            return

        # Case 2: Source is a file
        src = p_enc_old if (os.path.exists(p_enc_old) and os.path.isfile(p_enc_old)) else \
              (p_raw_old if (os.path.exists(p_raw_old) and os.path.isfile(p_raw_old)) else None)

        if not src:
            raise SFTPNoSuchFile(f"Source file not found: {v_old}")

        is_enc = src.endswith(".osi")
        dst = self.vfs.resolve_physical_path(v_new, is_encrypted_file=is_enc)
        dst_dir_conflict = self.vfs.resolve_physical_path(v_new, is_encrypted_file=False)
        if os.path.exists(dst_dir_conflict) and os.path.isdir(dst_dir_conflict):
            raise SFTPFileIsADirectory(f"Destination is a directory: {v_new}")

        parent_dst = os.path.dirname(dst)
        if not os.path.exists(parent_dst) or not os.path.isdir(parent_dst):
            raise SFTPNoSuchFile(f"Destination parent directory does not exist: {v_new}")

        dst_alt = self.vfs.resolve_physical_path(v_new, is_encrypted_file=not is_enc)
        if not overwrite and (os.path.exists(dst) or os.path.exists(dst_alt)):
            raise SFTPFileAlreadyExists(f"Destination file already exists: {v_new}")

        # Atomic replace supports posix_rename overwriting existing destination on Windows & Linux
        os.replace(src, dst)
        if os.path.exists(dst_alt) and dst_alt != dst and os.path.isfile(dst_alt):
            try:
                os.remove(dst_alt)
            except Exception:
                pass

        if self.db:
            meta = get_identity_file_metadata(self.db, self.tenant, v_old)
            if meta:
                delete_identity_file_metadata(self.db, self.tenant, v_old)
                save_identity_file_metadata(self.db, self.tenant, v_new, meta["file_size_bytes"], meta["sha256_hash"])
            self.db.log_event("FILE_RENAME", self.tenant["id"], self.peer_ip, f"Renamed '{to_org_vpath(self.tenant, v_old)}' to '{to_org_vpath(self.tenant, v_new)}'", org_id=self.org_id)

    def rename(self, oldpath: bytes, newpath: bytes):
        self._do_rename(oldpath, newpath, overwrite=False)

    def posix_rename(self, oldpath: bytes, newpath: bytes):
        """Implements OpenSSH posix-rename@openssh.com extension with atomic overwrite & folder metadata sync."""
        self._do_rename(oldpath, newpath, overwrite=True)
