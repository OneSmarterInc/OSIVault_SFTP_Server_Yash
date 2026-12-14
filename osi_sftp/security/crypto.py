"""
OSI Secure SFTP Vault — Cryptographic Engine
Provides AES-256-GCM zero-trust at-rest encryption with HKDF key derivation.
Supports:
  - Format v1 (OSIVAULT\\x01): Single-shot AES-256-GCM AEAD (legacy & <= 4MB objects)
  - Format v2 (OSIVAULT\\x02): Chunked 1MB streaming AES-256-GCM AEAD with O(1) random-access seek
Files stored on disk are completely unreadable without the tenant-specific derived key.
"""

import os
import io
import struct
import hashlib
import secrets
from typing import Tuple, Optional, Iterator, BinaryIO
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

MAGIC_HEADER = b"OSIVAULT"
FORMAT_VERSION = b"\x01"
FORMAT_VERSION_V2 = b"\x02"
SALT_SIZE = 16
NONCE_SIZE = 12
V2_BASE_NONCE_SIZE = 8
V2_DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MB per AEAD frame
STREAM_THRESHOLD_BYTES = 4 * 1024 * 1024  # Files > 4 MB automatically stream via v2


class _VaultV2StreamReader:
    """
    Memory-bounded, seekable O(1) random-access decrypting reader for OSIVAULT\\x02 files.
    Holds at most 1 decrypted 1 MB chunk in RAM regardless of total file size (multi-GB safe).
    """

    def __init__(self, file_path: str, aesgcm: AESGCM, header: bytes, base_nonce: bytes, chunk_size: int):
        if chunk_size <= 0 or chunk_size > 64 * 1024 * 1024:
            raise ValueError("Invalid OSIVAULT v2 chunk size in header.")
        self.file_path = file_path
        self._fh = open(file_path, "rb")
        self._aesgcm = aesgcm
        self._header = header
        self._base_nonce = base_nonce
        self._chunk_size = chunk_size
        self._header_len = len(header)  # 37 bytes
        self._frame_stride = 5 + chunk_size + 16
        self._file_size = os.path.getsize(file_path)
        self._pos = 0
        self._cached_chunk_idx = -1
        self._cached_chunk_data = b""
        self._closed = False
        self.total_size = self._compute_plaintext_size()

    def _compute_plaintext_size(self) -> int:
        if self._file_size < self._header_len + 5 + 16:
            raise ValueError("Corrupt OSIVAULT v2 file: truncated header or missing final frame.")
        body_len = self._file_size - self._header_len
        # Last frame may be shorter than frame_stride, all prior frames are exact frame_stride
        full_chunks = body_len // self._frame_stride
        rem = body_len % self._frame_stride
        if rem == 0 and full_chunks > 0:
            # Exact match means last frame happened to be full chunk_size
            last_chunk_idx = full_chunks - 1
            last_frame_offset = self._header_len + last_chunk_idx * self._frame_stride
        else:
            last_chunk_idx = full_chunks
            last_frame_offset = self._header_len + last_chunk_idx * self._frame_stride

        self._fh.seek(last_frame_offset)
        frame_hdr = self._fh.read(5)
        if len(frame_hdr) < 5:
            raise ValueError("Corrupt OSIVAULT v2 file: incomplete final frame header.")
        ct_len, is_final = struct.unpack(">IB", frame_hdr)
        if is_final != 1 or ct_len < 16:
            raise ValueError("Corrupt OSIVAULT v2 file: invalid terminal AEAD frame.")
        expected_end = last_frame_offset + 5 + ct_len
        if expected_end != self._file_size:
            raise ValueError("Corrupt OSIVAULT v2 file: trailing bytes or frame length mismatch.")
        last_plain_len = ct_len - 16
        # Verify final frame AEAD tag immediately (ensures 0-byte and truncated tails fail on open)
        ct = self._fh.read(ct_len)
        if len(ct) != ct_len:
            raise ValueError("Corrupt OSIVAULT v2 file: truncated final frame payload.")
        chunk_nonce = self._base_nonce + struct.pack(">I", last_chunk_idx)
        aad = self._header + struct.pack(">IB", last_chunk_idx, is_final)
        self._cached_chunk_data = self._aesgcm.decrypt(chunk_nonce, ct, aad)
        self._cached_chunk_idx = last_chunk_idx
        return (last_chunk_idx * self._chunk_size) + last_plain_len

    def _load_chunk(self, chunk_idx: int) -> bytes:
        if chunk_idx == self._cached_chunk_idx:
            return self._cached_chunk_data

        frame_offset = self._header_len + chunk_idx * self._frame_stride
        if frame_offset >= self._file_size:
            return b""

        self._fh.seek(frame_offset)
        frame_hdr = self._fh.read(5)
        if len(frame_hdr) < 5:
            raise ValueError(f"Corrupt OSIVAULT v2 frame header at chunk {chunk_idx}")
        ct_len, is_final = struct.unpack(">IB", frame_hdr)
        if ct_len < 16 or (is_final not in (0, 1)):
            raise ValueError(f"Invalid OSIVAULT v2 frame metadata at chunk {chunk_idx}")

        ct = self._fh.read(ct_len)
        if len(ct) != ct_len:
            raise ValueError(f"Truncated OSIVAULT v2 ciphertext at chunk {chunk_idx}")

        chunk_nonce = self._base_nonce + struct.pack(">I", chunk_idx)
        aad = self._header + struct.pack(">IB", chunk_idx, is_final)
        plaintext = self._aesgcm.decrypt(chunk_nonce, ct, aad)

        self._cached_chunk_idx = chunk_idx
        self._cached_chunk_data = plaintext
        return plaintext

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self.total_size + offset
        else:
            raise ValueError(f"Invalid whence: {whence}")
        self._pos = max(0, target)
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError("I/O operation on closed vault reader.")
        if self._pos >= self.total_size:
            return b""
        if size is None or size < 0:
            to_read = self.total_size - self._pos
        else:
            to_read = min(size, self.total_size - self._pos)
        if to_read <= 0:
            return b""

        out = bytearray()
        remaining = to_read
        while remaining > 0 and self._pos < self.total_size:
            chunk_idx = self._pos // self._chunk_size
            in_chunk_offset = self._pos % self._chunk_size
            chunk_plain = self._load_chunk(chunk_idx)
            if in_chunk_offset >= len(chunk_plain):
                break
            take = min(remaining, len(chunk_plain) - in_chunk_offset)
            out.extend(chunk_plain[in_chunk_offset:in_chunk_offset + take])
            self._pos += take
            remaining -= take
        return bytes(out)

    def close(self):
        if not self._closed:
            self._closed = True
            self._cached_chunk_data = b""
            try:
                self._fh.close()
            except Exception:
                pass


class _VaultV1BytesReader:
    """Seekable reader wrapper around decrypted v1 or raw plaintext bytes."""

    def __init__(self, plaintext: bytes):
        self._buf = io.BytesIO(plaintext)
        self.total_size = len(plaintext)

    def tell(self) -> int:
        return self._buf.tell()

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self._buf.seek(offset, whence)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def close(self):
        self._buf.close()


class VaultCryptoEngine:
    def __init__(self, master_key_path: str = None, storage_sync=None):
        if not master_key_path:
            base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            storage_dir = os.environ.get("OSI_STORAGE_DIR", os.path.join(base_dir, "storage"))
            master_key_path = os.path.join(storage_dir, "keys", "vault_master.key")
        self.master_key_path = os.path.abspath(master_key_path)
        self.master_key = self._load_or_generate_master_key()
        self.storage_sync = storage_sync

    def _load_or_generate_master_key(self) -> bytes:
        os.makedirs(os.path.dirname(self.master_key_path), exist_ok=True)
        if os.path.exists(self.master_key_path):
            with open(self.master_key_path, "rb") as f:
                key = f.read().strip()
                if len(key) == 32:
                    return key
        # Generate new 256-bit cryptographically secure key
        new_key = secrets.token_bytes(32)
        with open(self.master_key_path, "wb") as f:
            f.write(new_key)
        try:
            os.chmod(self.master_key_path, 0o600)
        except Exception:
            pass
        return new_key

    def _derive_tenant_key(self, tenant_id: str, salt: bytes) -> bytes:
        """Derives a distinct 256-bit AES key per tenant and file salt using HKDF-SHA256."""
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=tenant_id.encode("utf-8")
        )
        return hkdf.derive(self.master_key)

    def encrypt_bytes(self, plaintext: bytes, tenant_id: str) -> bytes:
        """
        Encrypts plaintext bytes with AES-256-GCM (v1 single-shot AEAD).
        Returns: MAGIC (8) + VERSION (1) + SALT (16) + NONCE (12) + CIPHERTEXT + TAG (16)
        """
        salt = secrets.token_bytes(SALT_SIZE)
        nonce = secrets.token_bytes(NONCE_SIZE)
        tenant_key = self._derive_tenant_key(tenant_id, salt)
        aesgcm = AESGCM(tenant_key)

        aad = MAGIC_HEADER + FORMAT_VERSION + salt + nonce
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)

        return aad + ciphertext

    def decrypt_bytes(self, encrypted_payload: bytes, tenant_id: str) -> bytes:
        """
        Decrypts an encrypted payload with AES-256-GCM.
        Automatically supports both Format v1 (single-shot) and Format v2 (chunked streaming).
        """
        header_end = len(MAGIC_HEADER)
        if len(encrypted_payload) < header_end + 1 or encrypted_payload[:header_end] != MAGIC_HEADER:
            raise ValueError("Invalid vault header: file is not encrypted with OSI Vault.")

        version = encrypted_payload[header_end:header_end + 1]
        if version == FORMAT_VERSION:
            min_len = len(MAGIC_HEADER) + 1 + SALT_SIZE + NONCE_SIZE + 16
            if len(encrypted_payload) < min_len:
                raise ValueError("Payload too short to be a valid encrypted vault object.")
            version_end = header_end + 1
            salt_end = version_end + SALT_SIZE
            nonce_end = salt_end + NONCE_SIZE

            salt = encrypted_payload[version_end:salt_end]
            nonce = encrypted_payload[salt_end:nonce_end]
            ciphertext = encrypted_payload[nonce_end:]
            aad = encrypted_payload[:nonce_end]

            tenant_key = self._derive_tenant_key(tenant_id, salt)
            aesgcm = AESGCM(tenant_key)
            return aesgcm.decrypt(nonce, ciphertext, aad)

        if version == FORMAT_VERSION_V2:
            v2_hdr_len = header_end + 1 + SALT_SIZE + V2_BASE_NONCE_SIZE + 4
            if len(encrypted_payload) < v2_hdr_len + 5 + 16:
                raise ValueError("Payload too short to be a valid OSIVAULT v2 object.")
            header = encrypted_payload[:v2_hdr_len]
            salt = encrypted_payload[header_end + 1:header_end + 1 + SALT_SIZE]
            base_nonce = encrypted_payload[header_end + 1 + SALT_SIZE:header_end + 1 + SALT_SIZE + V2_BASE_NONCE_SIZE]
            tenant_key = self._derive_tenant_key(tenant_id, salt)
            aesgcm = AESGCM(tenant_key)

            pos = v2_hdr_len
            chunk_idx = 0
            out = bytearray()
            seen_final = False
            while pos < len(encrypted_payload):
                if pos + 5 > len(encrypted_payload):
                    raise ValueError("Truncated OSIVAULT v2 frame header.")
                ct_len, is_final = struct.unpack(">IB", encrypted_payload[pos:pos + 5])
                pos += 5
                if ct_len < 16 or pos + ct_len > len(encrypted_payload):
                    raise ValueError("Truncated or corrupt OSIVAULT v2 ciphertext frame.")
                ct = encrypted_payload[pos:pos + ct_len]
                pos += ct_len
                chunk_nonce = base_nonce + struct.pack(">I", chunk_idx)
                aad = header + struct.pack(">IB", chunk_idx, is_final)
                out.extend(aesgcm.decrypt(chunk_nonce, ct, aad))
                chunk_idx += 1
                if is_final == 1:
                    seen_final = True
                    break
            if not seen_final or pos != len(encrypted_payload):
                raise ValueError("Corrupt OSIVAULT v2 stream: missing final frame or trailing bytes.")
            return bytes(out)

        raise ValueError(f"Unsupported vault format version: {version!r}")

    def encrypt_file_stream(
        self,
        src_stream: BinaryIO,
        dest_file: str,
        tenant_id: str,
        total_bytes_hint: Optional[int] = None,
        chunk_size: int = V2_DEFAULT_CHUNK_SIZE
    ) -> Tuple[int, str]:
        """
        Atomically encrypts a seekable binary stream to dest_file while computing plaintext SHA-256.
        Uses v1 for files <= 4 MB (full backward compatibility) and v2 chunked streaming above 4 MB
        so multi-GB transfers remain bounded in RAM (~1-4 MB).
        Returns: (plaintext_size_bytes, plaintext_sha256_hex)
        """
        dest_abs = os.path.abspath(dest_file)
        dest_dir = os.path.dirname(dest_abs)
        os.makedirs(dest_dir, exist_ok=True)
        tmp_path = os.path.join(dest_dir, f".osi_vault_tmp_{secrets.token_hex(8)}.osi")

        src_stream.seek(0)
        if total_bytes_hint is None:
            src_stream.seek(0, io.SEEK_END)
            total_bytes_hint = src_stream.tell()
            src_stream.seek(0)

        try:
            if total_bytes_hint <= STREAM_THRESHOLD_BYTES:
                plaintext = src_stream.read()
                sha256_hex = hashlib.sha256(plaintext).hexdigest()
                ciphertext = self.encrypt_bytes(plaintext, tenant_id)
                with open(tmp_path, "wb") as out_f:
                    out_f.write(ciphertext)
                os.replace(tmp_path, dest_abs)
                if self.storage_sync:
                    self.storage_sync.push_file(dest_abs, tenant_id)
                return len(plaintext), sha256_hex

            # Streaming OSIVAULT v2 chunked AES-256-GCM
            salt = secrets.token_bytes(SALT_SIZE)
            base_nonce = secrets.token_bytes(V2_BASE_NONCE_SIZE)
            tenant_key = self._derive_tenant_key(tenant_id, salt)
            aesgcm = AESGCM(tenant_key)

            header = MAGIC_HEADER + FORMAT_VERSION_V2 + salt + base_nonce + struct.pack(">I", chunk_size)
            hasher = hashlib.sha256()
            total_plain = 0

            with open(tmp_path, "wb") as out_f:
                out_f.write(header)
                current = src_stream.read(chunk_size)
                chunk_idx = 0
                while True:
                    nxt = src_stream.read(chunk_size)
                    is_final = 1 if len(nxt) == 0 else 0

                    hasher.update(current)
                    total_plain += len(current)

                    chunk_nonce = base_nonce + struct.pack(">I", chunk_idx)
                    aad = header + struct.pack(">IB", chunk_idx, is_final)
                    ct = aesgcm.encrypt(chunk_nonce, current, aad)
                    out_f.write(struct.pack(">IB", len(ct), is_final))
                    out_f.write(ct)

                    chunk_idx += 1
                    if is_final == 1:
                        break
                    current = nxt

            os.replace(tmp_path, dest_abs)
            if self.storage_sync:
                self.storage_sync.push_file(dest_abs, tenant_id)
            return total_plain, hasher.hexdigest()
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass
            raise

    def open_decrypted_reader(self, file_path: str, tenant_id: str):
        """
        Opens a seekable decrypting reader for v1, v2, or raw plaintext files.
        v2 files stream chunk-by-chunk with O(1) seek and ~1 MB RAM footprint.
        """
        if self.storage_sync:
            self.storage_sync.ensure_local_file(file_path, tenant_id)
        if not os.path.exists(file_path):
            raise FileNotFoundError(file_path)

        with open(file_path, "rb") as f:
            magic = f.read(len(MAGIC_HEADER))
            if magic != MAGIC_HEADER:
                # Legacy unencrypted raw file fallback
                f.seek(0)
                return _VaultV1BytesReader(f.read())
            ver = f.read(1)
            if ver == FORMAT_VERSION:
                f.seek(0)
                return _VaultV1BytesReader(self.decrypt_bytes(f.read(), tenant_id))
            if ver == FORMAT_VERSION_V2:
                v2_hdr_len = len(MAGIC_HEADER) + 1 + SALT_SIZE + V2_BASE_NONCE_SIZE + 4
                f.seek(0)
                header = f.read(v2_hdr_len)
                if len(header) < v2_hdr_len:
                    raise ValueError("Truncated OSIVAULT v2 header.")
                salt_start = len(MAGIC_HEADER) + 1
                salt = header[salt_start:salt_start + SALT_SIZE]
                base_nonce = header[salt_start + SALT_SIZE:salt_start + SALT_SIZE + V2_BASE_NONCE_SIZE]
                chunk_size = struct.unpack(">I", header[-4:])[0]
                tenant_key = self._derive_tenant_key(tenant_id, salt)
                aesgcm = AESGCM(tenant_key)
                return _VaultV2StreamReader(file_path, aesgcm, header, base_nonce, chunk_size)

            raise ValueError(f"Unsupported vault format version: {ver!r}")

    def iter_decrypted_chunks(self, file_path: str, tenant_id: str, read_size: int = 1024 * 1024) -> Iterator[bytes]:
        """Generator yielding decrypted plaintext chunks without holding multi-GB files in memory."""
        reader = self.open_decrypted_reader(file_path, tenant_id)
        try:
            while True:
                chunk = reader.read(read_size)
                if not chunk:
                    break
                yield chunk
        finally:
            reader.close()

    def encrypt_file(self, src_file: str, dest_file: str, tenant_id: str):
        """Encrypts a file from disk and saves as an encrypted vault object."""
        with open(src_file, "rb") as f:
            self.encrypt_file_stream(f, dest_file, tenant_id)

    def decrypt_file(self, src_file: str, dest_file: str, tenant_id: str):
        """Decrypts an encrypted vault object and writes the plaintext."""
        os.makedirs(os.path.dirname(os.path.abspath(dest_file)), exist_ok=True)
        with open(dest_file, "wb") as out_f:
            for chunk in self.iter_decrypted_chunks(src_file, tenant_id):
                out_f.write(chunk)

    def is_encrypted_file(self, file_path: str) -> bool:
        """Quickly inspects file header to check if it's an encrypted vault object."""
        if not os.path.exists(file_path) or os.path.getsize(file_path) < len(MAGIC_HEADER):
            return False
        try:
            with open(file_path, "rb") as f:
                header = f.read(len(MAGIC_HEADER))
                return header == MAGIC_HEADER
        except Exception:
            return False


def compute_sha256(data: bytes) -> str:
    """Computes SHA-256 hex digest for arbitrary bytes."""
    return hashlib.sha256(data).hexdigest()
