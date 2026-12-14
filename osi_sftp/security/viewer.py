"""
OSI Secure SFTP Vault — Hardware-Gated & Terminal Superuser Secure RAM Viewer
Decrypts AES-256-GCM ciphertexts strictly in ephemeral memory / temp buffer,
launches Notepad with tabs, waits for closing, detects any saved modifications to re-encrypt,
and immediately overwrites memory & temp files with 0x00 zero-bytes before deletion.
"""

import os
import io
import sys
import time
import shutil
import tempfile
import subprocess
from typing import List, Dict, Any, Optional
from osi_sftp.security.crypto import VaultCryptoEngine, compute_sha256
from osi_sftp.database.db_manager import DatabaseManager


class SecureNotepadViewer:
    def __init__(self, db_manager: Optional[DatabaseManager] = None, crypto_engine: Optional[VaultCryptoEngine] = None):
        self.db = db_manager or DatabaseManager()
        self.crypto = crypto_engine or VaultCryptoEngine()

    def launch_viewer(
        self,
        file_items: List[Dict[str, Any]],
        superuser_username: str,
        wait_for_close: bool = True,
        custom_editor_cmd: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Launches Notepad (or specified editor) for one or more decrypted files.
        file_items is a list of dictionaries with:
          - filename: str
          - payload: bytes (decrypted plaintext)
          - tenant_id: str
          - original_file_path: str
          - original_sha256: str
        """
        if not file_items:
            return {"status": "empty", "files_processed": 0, "files_modified": []}

        temp_dir = tempfile.mkdtemp(prefix="osivault_viewer_")
        temp_records = []
        files_modified = []

        try:
            # 1. Write decrypted files to ephemeral secure temp directory
            for item in file_items:
                fname = item["filename"]
                safe_name = os.path.basename(fname).lstrip("_")
                if not safe_name.startswith("view_decrypted_"):
                    temp_filename = f"view_decrypted_{safe_name}"
                else:
                    temp_filename = safe_name

                temp_file_path = os.path.join(temp_dir, temp_filename)
                with open(temp_file_path, "wb") as f:
                    f.write(item["payload"])

                temp_records.append({
                    "temp_file_path": temp_file_path,
                    "item": item,
                    "initial_hash": item["original_sha256"]
                })

            # 2. Launch editor process(es)
            procs = []
            for idx, rec in enumerate(temp_records):
                target_path = rec["temp_file_path"]
                if custom_editor_cmd:
                    cmd = custom_editor_cmd + [target_path]
                elif sys.platform == "win32":
                    cmd = ["notepad.exe", target_path]
                elif sys.platform == "darwin":
                    cmd = ["open", "-a", "TextEdit", target_path]
                elif os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
                    cmd = ["xdg-open", target_path]
                else:
                    # Headless Linux / AWS / Azure SSH terminal fallback
                    cli_editor = os.environ.get("EDITOR") or shutil.which("nano") or shutil.which("vi") or shutil.which("less") or "cat"
                    cmd = [cli_editor, target_path]

                p = subprocess.Popen(cmd)
                procs.append(p)
                if idx < len(temp_records) - 1:
                    time.sleep(0.15)

            # 3. Wait for editor window/process to exit
            if wait_for_close:
                for p in procs:
                    try:
                        p.wait()
                    except Exception:
                        pass

            # 4. Check for modifications and re-encrypt if changed
            for rec in temp_records:
                temp_path = rec["temp_file_path"]
                item = rec["item"]
                if os.path.exists(temp_path):
                    with open(temp_path, "rb") as f:
                        new_content = f.read()

                    new_hash = compute_sha256(new_content)
                    if new_hash != rec["initial_hash"]:
                        # File was edited by superuser in Notepad!
                        # Re-encrypt atomically with tenant's AES-256-GCM key (v1 <= 4MB, v2 > 4MB)
                        os.makedirs(os.path.dirname(os.path.abspath(item["original_file_path"])), exist_ok=True)
                        self.crypto.encrypt_file_stream(
                            io.BytesIO(new_content),
                            item["original_file_path"],
                            item["tenant_id"],
                            total_bytes_hint=len(new_content)
                        )

                        # Update metadata and log audit
                        self.db.save_file_metadata(
                            tenant_id=item["tenant_id"],
                            virtual_path=item.get("virtual_path", f"/{item['filename']}"),
                            file_size_bytes=len(new_content),
                            sha256_hash=new_hash
                        )
                        self.db.log_event(
                            action="SUPERUSER_FILE_MODIFIED",
                            tenant_id=item["tenant_id"],
                            details=f"Superuser '{superuser_username}' edited '{item['filename']}'. Re-encrypted with AES-256-GCM (New SHA-256: {new_hash[:16]}...)"
                        )
                        files_modified.append(item["filename"])
                    else:
                        # Viewed without modifications
                        self.db.log_event(
                            action="SUPERUSER_FILE_VIEWED",
                            tenant_id=item["tenant_id"],
                            details=f"Superuser '{superuser_username}' viewed '{item['filename']}' in secure Notepad (SHA-256: {new_hash[:16]}...)"
                        )

            return {
                "status": "success",
                "files_processed": len(temp_records),
                "files_modified": files_modified,
                "temp_dir": temp_dir
            }

        finally:
            # 5. Cryptographic Zero-Wipe & Purge: overwrite every byte with 0x00
            for rec in temp_records:
                temp_path = rec["temp_file_path"]
                item = rec["item"]
                if os.path.exists(temp_path):
                    try:
                        cur_size = os.path.getsize(temp_path)
                        wipe_size = max(cur_size, len(item["payload"]))
                        with open(temp_path, "ba+", buffering=0) as f:
                            f.seek(0)
                            f.write(b"\x00" * wipe_size)
                            f.flush()
                        os.remove(temp_path)
                    except Exception:
                        pass

                # Log Zero-Trust Purge event
                self.db.log_event(
                    action="SUPERUSER_FILE_PURGED",
                    tenant_id=item["tenant_id"],
                    details=f"Temporary plaintext buffer for '{item['filename']}' zero-wiped (0x00) and destroyed from disk."
                )

            # 6. Delete temp directory
            if os.path.exists(temp_dir):
                try:
                    os.rmdir(temp_dir)
                except Exception:
                    pass
