"""
OSI Secure SFTP Vault — Production Future-Proof Upgrades Verification Suite
Tests:
  1. Shared DB-backed Brute-Force RateLimiter across independent server nodes + NAT isolation
  2. Pluggable StorageBackend Sync Bridge (Node 1 upload -> Node 2 empty disk transparent S3 hydration/rename/delete)
  3. Production Security Guard (OSI_ENV=production enforces strong admin password) + /readyz probe
  4. Optional SMTP InviteMailer (offline safe fallback + mocked SMTP delivery on both Super Admin & Org Admin invites)
  5. Atomic Schedule & Job Claiming (SQLite BEGIN IMMEDIATE + Live PostgreSQL 18 FOR UPDATE SKIP LOCKED race test)
"""

import io
import os
import sys
import uuid
import shutil
import tempfile
import posixpath
import threading
import datetime
import unittest
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from osi_sftp.core.server import SFTPServer
from osi_sftp.core.mailer import InviteMailer
from osi_sftp.database.db_manager import DatabaseManager, _load_config_database_url
from osi_sftp.security.rate_limiter import RateLimiter
from osi_sftp.security.vfs import VFSJail
from osi_sftp.storage.base import StorageBackend
from osi_sftp.storage.sync import VaultStorageSync, resolve_vault_target, delete_vault_target
from osi_sftp.web.app import create_web_app


class _InMemoryObjectStorage(StorageBackend):
    """Deterministic in-memory object store simulating S3/MinIO across multiple stateless nodes."""

    backend_name = "s3"

    def __init__(self):
        self.objects = {}
        self._lock = threading.Lock()

    def resolve_key(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> str:
        rel = virtual_path.strip("/")
        suffix = ".osi" if encrypted else ""
        return f"osi-vault/{scope_id}/{rel}{suffix}" if rel else f"osi-vault/{scope_id}"

    def exists(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> bool:
        return self.resolve_key(scope_id, virtual_path, encrypted=encrypted) in self.objects

    def write_from_stream(self, scope_id: str, virtual_path: str, stream, encrypted: bool = True) -> int:
        key = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        data = stream.read()
        with self._lock:
            self.objects[key] = data
        return len(data)

    def open_read_stream(self, scope_id: str, virtual_path: str, encrypted: bool = True):
        key = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        if key not in self.objects:
            raise FileNotFoundError(key)
        return io.BytesIO(self.objects[key])

    def delete(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> bool:
        key = self.resolve_key(scope_id, virtual_path, encrypted=encrypted)
        with self._lock:
            return self.objects.pop(key, None) is not None

    def usage_bytes(self, scope_id: str) -> int:
        prefix = f"osi-vault/{scope_id}/"
        return sum(len(v) for k, v in self.objects.items() if k.startswith(prefix))

    def list_objects(self, scope_id: str, prefix: str = "/"):
        norm = prefix.strip("/")
        base = f"osi-vault/{scope_id}/"
        target_pref = base + (norm + "/" if norm else "")
        out = []
        for k, v in list(self.objects.items()):
            if k.startswith(base) and (k.startswith(target_pref) or norm == ""):
                rel = k[len(base):]
                vp = "/" + (rel[:-4] if rel.endswith(".osi") else rel)
                out.append({"virtual_path": posixpath.normpath(vp), "disk_bytes": len(v)})
        return out


class TestFutureProofUpgrades(unittest.TestCase):
    def setUp(self):
        self.tmp_root = tempfile.mkdtemp(prefix="osi_future_qa_")

    def tearDown(self):
        shutil.rmtree(self.tmp_root, ignore_errors=True)

    def test_01_shared_db_rate_limiter_across_nodes(self):
        db = DatabaseManager(db_path=os.path.join(self.tmp_root, "shared_rl.db"))
        try:
            node_a = RateLimiter(max_failures=3, window_seconds=120, lockout_seconds=300, db_manager=db)
            node_b = RateLimiter(max_failures=3, window_seconds=120, lockout_seconds=300, db_manager=db)

            key_alice = RateLimiter.make_account_key("198.51.100.10", "acme/alice")
            key_bob = RateLimiter.make_account_key("198.51.100.10", "acme/bob")

            self.assertFalse(node_a.record_failure(key_alice))
            self.assertFalse(node_a.record_failure(key_alice))
            # Third failure happens on a DIFFERENT server node
            self.assertTrue(node_b.record_failure(key_alice))

            # Both nodes lock alice; bob behind same corporate NAT IP remains unaffected
            self.assertTrue(node_a.is_locked(key_alice)[0])
            self.assertTrue(node_b.is_locked(key_alice)[0])
            self.assertFalse(node_a.is_locked(key_bob)[0])

            # Success clears shared lockout across nodes
            node_b.record_success(key_alice)
            self.assertFalse(node_a.is_locked(key_alice)[0])
        finally:
            db.close()

    def test_02_multi_node_s3_sync_encrypt_hydrate_rename_delete(self):
        shared_s3 = _InMemoryObjectStorage()
        node1_dir = os.path.join(self.tmp_root, "node1")
        node2_dir = os.path.join(self.tmp_root, "node2")
        keys_shared = os.path.join(self.tmp_root, "shared_keys")

        srv1 = SFTPServer(
            host="127.0.0.1",
            sftp_port=0,
            web_port=0,
            storage_dir=node1_dir,
            db_path=os.path.join(self.tmp_root, "vault.db"),
            storage_backend=shared_s3,
        )
        srv2 = SFTPServer(
            host="127.0.0.1",
            sftp_port=0,
            web_port=0,
            storage_dir=node2_dir,
            db_path=os.path.join(self.tmp_root, "vault.db"),
            storage_backend=shared_s3,
        )
        # Share the vault master key across stateless cluster nodes
        srv2.crypto.master_key = srv1.crypto.master_key

        try:
            scope = "org_healthcare"
            payload = b"PATIENT_BATCH=CONFIDENTIAL_E2E_S3_SYNC\n" * 200
            vfs1 = VFSJail(srv1.vault_root, scope, 50 * 1024 * 1024)
            phys1 = vfs1.resolve_physical_path("/reports/daily.csv", is_encrypted_file=True)

            # Node 1 encrypts locally -> automatically pushed to shared S3 storage
            sz, sha = srv1.crypto.encrypt_file_stream(io.BytesIO(payload), phys1, scope, len(payload))
            self.assertEqual(sz, len(payload))
            self.assertTrue(shared_s3.exists(scope, "/reports/daily.csv", encrypted=True))
            # Ciphertext stored in S3 has OSIVAULT header & zero plaintext
            s3_raw = shared_s3.open_read_stream(scope, "/reports/daily.csv", encrypted=True).read()
            self.assertTrue(s3_raw.startswith(b"OSIVAULT"))
            self.assertNotIn(b"PATIENT_BATCH", s3_raw)

            # Node 2 starts with empty local vault_root -> resolves, hydrates & decrypts cleanly
            vfs2 = VFSJail(srv2.vault_root, scope, 50 * 1024 * 1024)
            srv2.storage_sync.hydrate_directory(scope, "/")
            target2 = resolve_vault_target(vfs2, srv2.storage_sync, "/reports/daily.csv")
            self.assertIsNotNone(target2)
            decrypted = b"".join(srv2.crypto.iter_decrypted_chunks(target2, scope))
            self.assertEqual(decrypted, payload)

            # Rename & Delete mirror cleanly to shared S3
            dst2 = vfs2.resolve_physical_path("/reports/daily_archived.csv", is_encrypted_file=True)
            os.replace(target2, dst2)
            srv2.storage_sync.rename_path(target2, dst2, scope)
            self.assertFalse(shared_s3.exists(scope, "/reports/daily.csv", encrypted=True))
            self.assertTrue(shared_s3.exists(scope, "/reports/daily_archived.csv", encrypted=True))

            self.assertTrue(delete_vault_target(vfs2, srv2.storage_sync, "/reports/daily_archived.csv"))
            self.assertFalse(shared_s3.exists(scope, "/reports/daily_archived.csv", encrypted=True))
        finally:
            srv1.db.close()
            srv2.db.close()

    def test_03_production_guard_and_readyz_and_optional_smtp_invites(self):
        # 1. Production mode rejects weak default admin password
        prod_dir = os.path.join(self.tmp_root, "prod_guard")
        prod_db = os.path.join(prod_dir, "vault.db")
        with patch.dict(os.environ, {"OSI_ENV": "production"}, clear=False):
            os.environ.pop("OSI_DEFAULT_ADMIN_PASSWORD", None)
            os.environ.pop("OSI_ALLOW_DEFAULT_ADMIN", None)
            with self.assertRaises(RuntimeError):
                SFTPServer(host="127.0.0.1", sftp_port=0, web_port=0, storage_dir=prod_dir, db_path=prod_db)

        # 2. Strong admin password boots cleanly + /readyz returns 200 OK
        strong_dir = os.path.join(self.tmp_root, "prod_ok")
        strong_db = os.path.join(strong_dir, "vault.db")
        with patch.dict(os.environ, {"OSI_ENV": "production", "OSI_DEFAULT_ADMIN_PASSWORD": "StrongProd!987654"}):
            srv = SFTPServer(host="127.0.0.1", sftp_port=0, web_port=0, storage_dir=strong_dir, db_path=strong_db)
            try:
                app = create_web_app(srv)
                client = TestClient(app)

                ready = client.get("/readyz")
                self.assertEqual(ready.status_code, 200)
                self.assertEqual(ready.json()["status"], "ready")
                self.assertTrue(ready.json()["db_ready"])
                self.assertTrue(ready.json()["vault_writable"])

                # Log in with strong admin password
                login_r = client.post("/login", data={"username": "admin", "password": "StrongProd!987654"}, follow_redirects=False)
                self.assertIn(login_r.status_code, (302, 303))

                # 3A. Invite without SMTP configured -> email_sent=False, invite still succeeds
                with patch.dict(os.environ, {"OSI_SMTP_HOST": ""}):
                    inv_no_smtp = client.post(
                        "/admin/api/invite",
                        json={"email": "client1@onesmarter.com", "quota_gb": 5.0, "organization_name": "Acme"},
                    )
                    self.assertEqual(inv_no_smtp.status_code, 200)
                    body = inv_no_smtp.json()
                    self.assertTrue(body["success"])
                    self.assertFalse(body["email_sent"])
                    self.assertIn("/onboard?token=", body["onboarding_url"])

                # 3B. Invite WITH SMTP configured -> sends clean onboarding link via SMTP
                fake_smtp = MagicMock()
                fake_smtp_cm = MagicMock()
                fake_smtp_cm.__enter__.return_value = fake_smtp
                fake_smtp_cm.__exit__.return_value = False
                with patch.dict(
                    os.environ,
                    {
                        "OSI_SMTP_HOST": "smtp.onesmarter.com",
                        "OSI_SMTP_PORT": "587",
                        "OSI_SMTP_USER": "vault@onesmarter.com",
                        "OSI_SMTP_PASSWORD": "smtp-secret-value",
                    },
                ), patch("smtplib.SMTP", return_value=fake_smtp_cm):
                    inv_smtp = client.post(
                        "/admin/api/invite",
                        json={"email": "client2@onesmarter.com", "quota_gb": 10.0, "organization_name": "Acme"},
                    )
                    self.assertEqual(inv_smtp.status_code, 200)
                    self.assertTrue(inv_smtp.json()["success"])
                    self.assertTrue(inv_smtp.json()["email_sent"])
                    fake_smtp.starttls.assert_called_once()
                    fake_smtp.login.assert_called_once()
                    fake_smtp.send_message.assert_called_once()
            finally:
                srv.db.close()

    def test_04_atomic_job_claim_sqlite_and_pg_sql_translation(self):
        from osi_sftp.database.pg_adapter import _translate_sql_to_postgres

        sql_sched, cap1 = _translate_sql_to_postgres(
            "SELECT * FROM scheduled_transfers WHERE is_active = 1 AND next_run_at <= ? ORDER BY next_run_at ASC FOR UPDATE SKIP LOCKED",
            has_params=True,
        )
        self.assertIn("FOR UPDATE SKIP LOCKED", sql_sched)
        self.assertIn("%s", sql_sched)
        self.assertFalse(cap1)

        db = DatabaseManager(db_path=os.path.join(self.tmp_root, "sqlite_claim.db"))
        try:
            org = db.orgs.create_organization("claim_org", "Claim Org", max_users=50)
            for idx in range(8):
                db.orgs.create_transfer_job(org["id"], "", "MANUAL_TRIGGER", {"seq": idx})
            claimed = []
            while True:
                batch = db.orgs.claim_pending_transfer_jobs(limit=3)
                if not batch:
                    break
                claimed.extend(r["id"] for r in batch)
            self.assertEqual(len(claimed), 8)
            self.assertEqual(len(set(claimed)), 8)
        finally:
            db.close()

    def test_05_postgres_live_concurrent_job_claim_zero_duplicates(self):
        pg_dsn = os.environ.get("OSI_DATABASE_URL") or _load_config_database_url()
        if not pg_dsn:
            self.skipTest("PostgreSQL DSN not configured.")

        import psycopg
        try:
            with psycopg.connect(pg_dsn, connect_timeout=2) as _:
                pass
        except Exception as exc:
            self.skipTest(f"PostgreSQL server unreachable in current network environment: {exc}")

        schema = f"qa_lock_{uuid.uuid4().hex[:8]}"
        db = DatabaseManager(database_url=pg_dsn, pg_schema=schema)
        try:
            org = db.orgs.create_organization("lock_org", "Lock Race Org", max_users=100)
            for idx in range(12):
                db.orgs.create_transfer_job(org["id"], "", "MANUAL_TRIGGER", {"seq": idx})

            claimed_ids = []
            lock = threading.Lock()
            barrier = threading.Barrier(4)

            def _worker():
                barrier.wait()
                while True:
                    batch = db.orgs.claim_pending_transfer_jobs(limit=2)
                    if not batch:
                        break
                    with lock:
                        claimed_ids.extend(r["id"] for r in batch)

            threads = [threading.Thread(target=_worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15)

            # Exactly 12 unique jobs claimed across 4 competing worker threads (zero duplicates!)
            self.assertEqual(len(claimed_ids), 12)
            self.assertEqual(len(set(claimed_ids)), 12)
        finally:
            db.close()
            try:
                with psycopg.connect(pg_dsn, autocommit=True, connect_timeout=10) as c:
                    c.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            except Exception:
                pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
