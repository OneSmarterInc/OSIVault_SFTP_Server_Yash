#!/usr/bin/env python3
"""
OSI Secure SFTP Vault — Automated Backup & Disaster Recovery Test Suite
Validates:
  1. Atomic SQLite online backup API execution without lockups
  2. Backup archive (.tar.gz) creation with cryptographic SHA-256 manifest
  3. Tamper detection: Modified backup payload must be detected and rejected
  4. Disaster Restore: Bit-for-bit file restoration of keys, database, and vault
"""

import os
import sys
import shutil
import tempfile
import tarfile
import json
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from osi_sftp.database.db_manager import DatabaseManager
from osi_sftp.security.crypto import VaultCryptoEngine, compute_sha256
from osi_sftp.cli.commands import create_vault_backup, restore_vault_backup

class TestBackupRestore(unittest.TestCase):
    def setUp(self):
        self.test_root = tempfile.mkdtemp(prefix="osi_backup_test_")
        self.storage_dir = os.path.join(self.test_root, "storage")
        self.keys_dir = os.path.join(self.storage_dir, "keys")
        self.vault_dir = os.path.join(self.storage_dir, "vault")
        self.db_path = os.path.join(self.storage_dir, "vault_master.db")
        self.backup_dest = os.path.join(self.test_root, "backups")

        os.makedirs(self.keys_dir, exist_ok=True)
        os.makedirs(self.vault_dir, exist_ok=True)
        os.makedirs(self.backup_dest, exist_ok=True)

        # 1. Initialize DB and insert dummy tenant
        self.db = DatabaseManager(db_path=self.db_path)
        self.db.create_tenant(
            tenant_id="tenant_dr_test",
            email="dr@osivault.com",
            username="dr_user",
            password_hash="testhash123",
            salt="testsalt123",
            totp_secret="JBSWY3DPEHPK3PXP"
        )

        # 2. Initialize Crypto and create sample encrypted files
        self.crypto = VaultCryptoEngine(master_key_path=os.path.join(self.keys_dir, "vault_master.key"))
        tenant_vault = os.path.join(self.vault_dir, "tenant_dr_test")
        os.makedirs(tenant_vault, exist_ok=True)

        sample_plain = b"DISASTER RECOVERY FINANCIAL PAYLOAD - TOP SECRET"
        enc_payload = self.crypto.encrypt_bytes(sample_plain, "tenant_dr_test")
        with open(os.path.join(tenant_vault, "dr_file.txt.osi"), "wb") as f:
            f.write(enc_payload)

        self.db.save_file_metadata("tenant_dr_test", "/dr_file.txt", len(sample_plain), compute_sha256(sample_plain))

    def tearDown(self):
        try:
            self.db.close()
        except Exception:
            pass
        if os.path.exists(self.test_root):
            shutil.rmtree(self.test_root, ignore_errors=True)

    def test_backup_and_restore_cycle(self):
        # 1. Run Backup
        archive_path = create_vault_backup(
            dest_dir=self.backup_dest,
            db=self.db,
            storage_dir=self.storage_dir
        )
        self.assertIsNotNone(archive_path)
        self.assertTrue(os.path.exists(archive_path))
        self.assertTrue(archive_path.endswith(".tar.gz"))

        # Inspect archive contents
        with tarfile.open(archive_path, "r:gz") as tar:
            names = tar.getnames()
            self.assertIn("manifest.json", names)
            self.assertIn("vault_master.db", names)

        # 2. Simulate complete storage wipeout / disaster
        self.db.close()
        shutil.rmtree(self.storage_dir)
        os.makedirs(self.storage_dir, exist_ok=True)
        self.assertFalse(os.path.exists(self.db_path))

        # 3. Run Restore
        restore_success = restore_vault_backup(
            archive_path=archive_path,
            storage_dir=self.storage_dir,
            force=True
        )
        self.assertTrue(restore_success)
        self.assertTrue(os.path.exists(self.db_path))

        # 4. Verify Restored Data Integrity
        restored_db = DatabaseManager(db_path=self.db_path)
        tenant = restored_db.get_tenant_by_username_or_email("dr_user")
        self.assertIsNotNone(tenant)
        self.assertEqual(tenant["email"], "dr@osivault.com")

        # Verify Restored Encrypted File & Decryption
        restored_crypto = VaultCryptoEngine(master_key_path=os.path.join(self.storage_dir, "keys", "vault_master.key"))
        restored_file = os.path.join(self.storage_dir, "vault", "tenant_dr_test", "dr_file.txt.osi")
        self.assertTrue(os.path.exists(restored_file))
        with open(restored_file, "rb") as f:
            restored_enc = f.read()
        decrypted = restored_crypto.decrypt_bytes(restored_enc, "tenant_dr_test")
        self.assertEqual(decrypted, b"DISASTER RECOVERY FINANCIAL PAYLOAD - TOP SECRET")
        restored_db.close()

    def test_tamper_detection_in_restore(self):
        # 1. Run Backup
        archive_path = create_vault_backup(
            dest_dir=self.backup_dest,
            db=self.db,
            storage_dir=self.storage_dir
        )

        # 2. Tamper with the archive: unpack, modify a file without updating manifest, repack
        tamper_dir = os.path.join(self.test_root, "tamper_staging")
        os.makedirs(tamper_dir, exist_ok=True)
        with tarfile.open(archive_path, "r:gz") as tar:
            if hasattr(tarfile, "data_filter"):
                tar.extractall(path=tamper_dir, filter="data")
            else:
                tar.extractall(path=tamper_dir)

        # Tamper with the database inside archive
        with open(os.path.join(tamper_dir, "vault_master.db"), "ab") as f:
            f.write(b"\x00\xFF\x00\xFFCORRUPTED_BYTES")

        tampered_archive = os.path.join(self.backup_dest, "tampered_backup.tar.gz")
        with tarfile.open(tampered_archive, "w:gz") as tar:
            for item in os.listdir(tamper_dir):
                tar.add(os.path.join(tamper_dir, item), arcname=item)

        # 3. Attempt Restore on tampered archive - MUST FAIL
        restore_res = restore_vault_backup(
            archive_path=tampered_archive,
            storage_dir=self.storage_dir,
            force=True
        )
        self.assertFalse(restore_res, "Restore MUST reject tampered archive with mismatched SHA-256!")

if __name__ == "__main__":
    unittest.main()
