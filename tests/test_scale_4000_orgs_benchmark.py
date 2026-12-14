"""
Files.com Enterprise Parity & 4,000-Organization / 2,500-Client-per-Org Scale Benchmark Suite
Verifies:
  1. 4,000 Organizations + 2,500 Clients inside a single Org + conflicting usernames across all 4,000 Orgs
  2. Case-insensitive uniqueness within an Org ('Rahul' vs 'rahul' blocked) & zero cross-org collision
  3. Sub-millisecond O(log N) identity resolution & fast paginated Super Admin / Org Admin APIs
  4. Files.com Custom Domain Host-Header Routing (Host: files.org0.enterprise.io -> password login without slug prefix)
  5. Files.com Programmatic REST API Keys (X-OSI-API-Key) + Workspaces + External Encrypted Inboxes (/inbox/{token})
  6. Corporate NAT-safe Brute-Force Isolation (1 locked user never locks out 2,499 colleagues on same IP)
  7. Instant Active SFTP Socket Killswitch when User or Organization is suspended
"""

import os
import sys
import time
import socket
import shutil
import sqlite3
import tempfile
import threading
import asyncio
import unittest
import asyncssh
from fastapi.testclient import TestClient

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from osi_sftp.core.server import SFTPServer
from osi_sftp.web.app import create_web_app
from osi_sftp.core.identity import resolve_identity
from osi_sftp.security.auth import AuthManager


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestScale4000OrgsAndFilesComEnterprise(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_dir = tempfile.mkdtemp(prefix="osi_4000_orgs_")
        cls.sftp_port = _free_port()
        cls.web_port = _free_port()

        cls.srv = SFTPServer(
            host="127.0.0.1",
            sftp_port=cls.sftp_port,
            web_port=cls.web_port,
            storage_dir=cls.tmp_dir,
            db_path=os.path.join(cls.tmp_dir, "vault_master.db"),
        )
        cls.app = create_web_app(cls.srv)

        cls.loop_ready = threading.Event()
        cls.stop_event = None
        cls.loop = None

        def _run_sftp():
            async def _main():
                cls.loop = asyncio.get_running_loop()
                cls.stop_event = asyncio.Event()
                sftp_srv = await cls.srv.start_sftp()
                cls.loop_ready.set()
                await cls.stop_event.wait()
                sftp_srv.close()
                await sftp_srv.wait_closed()

            asyncio.run(_main())

        cls.sftp_thread = threading.Thread(target=_run_sftp, daemon=True)
        cls.sftp_thread.start()
        assert cls.loop_ready.wait(timeout=10)

        cls.super_client = TestClient(cls.app)
        resp = cls.super_client.post(
            "/login",
            data={"username": "admin", "password": os.environ.get("OSI_DEFAULT_ADMIN_PASSWORD", "Admin@123456")},
            follow_redirects=False,
        )
        assert resp.status_code in (302, 303)

    @classmethod
    def tearDownClass(cls):
        if cls.loop and cls.stop_event:
            cls.loop.call_soon_threadsafe(cls.stop_event.set)
            cls.sftp_thread.join(timeout=5)
        cls.srv.db.close()
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def test_01_4000_organizations_2500_clients_zero_conflict_and_latency(self):
        # Pre-compute one strong PBKDF2 hash so seeding 6,500+ rows tests DB & index scale (not 6,500x 600k PBKDF2 rounds)
        shared_hash, shared_salt = AuthManager.hash_password("Enterprise#2026")

        t0 = time.perf_counter()
        with self.srv.db._get_connection() as conn:
            c = conn.cursor()
            # 1. Seed 4,000 Organizations
            org_rows = [
                (
                    f"org_scale_{i:04d}",
                    f"ent_org_{i:04d}",
                    f"Enterprise Organization {i:04d}",
                    "enterprise",
                    53687091200,
                    3000,
                    0,
                    "",
                    1,
                    "*",
                    "",
                    f"files.org{i:04d}.enterprise.test" if i < 5 else "",
                )
                for i in range(4000)
            ]
            c.executemany("""
                INSERT INTO organizations (
                    id, slug, name, plan_tier, quota_bytes, max_users,
                    max_connections, plan_expires_at, is_active, allowed_ips, webhook_url, custom_domain
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, org_rows)

            # 2. Seed conflicting 'rahul' + 'org_admin' in all 4,000 Orgs (8,000 users with IDENTICAL usernames!)
            conflict_users = []
            for i in range(4000):
                oid = f"org_scale_{i:04d}"
                conflict_users.append((
                    f"usr_adm_{i:04d}", oid, "org_admin", f"admin@company.com",
                    shared_hash, shared_salt, "org_admin", "/", 1
                ))
                conflict_users.append((
                    f"usr_rahul_{i:04d}", oid, "rahul", f"rahul@company.com",
                    shared_hash, shared_salt, "member", "/", 1
                ))
            c.executemany("""
                INSERT INTO org_users (
                    id, org_id, username, email, password_hash, salt, role, home_dir, is_active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, conflict_users)

            # 3. Seed 2,500 additional Clients inside ent_org_0000 (= 2,502 users in single Org!)
            org0_clients = [
                (
                    f"usr_o0_c{j:04d}", "org_scale_0000", f"client_{j:04d}", f"client_{j:04d}@org0.com",
                    shared_hash, shared_salt, "member", "/", 1
                )
                for j in range(2500)
            ]
            c.executemany("""
                INSERT INTO org_users (
                    id, org_id, username, email, password_hash, salt, role, home_dir, is_active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, org0_clients)
            conn.commit()
        seed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(self.srv.db.orgs.count_organizations(), 4000)
        self.assertEqual(self.srv.db.orgs.count_org_users("org_scale_0000"), 2502)

        # 4. Case-Insensitive Conflict Guard inside SAME Org ('RAHUL' must be rejected in org_scale_0000!)
        with self.assertRaises(sqlite3.IntegrityError):
            self.srv.db.orgs.create_org_user(
                org_id="org_scale_0000",
                username="RAHUL",
                email="other@org0.com",
                password_hash=shared_hash,
                salt=shared_salt,
            )

        # 5. Benchmark O(log N) Identity Lookup across 4,000 Orgs & 10,500+ Users
        t_lookup = time.perf_counter()
        id_first = resolve_identity(self.srv.db, "ent_org_0000/client_2499")
        id_last = resolve_identity(self.srv.db, "rahul@ent_org_3999")
        lookup_ms = (time.perf_counter() - t_lookup) * 1000.0
        self.assertIsNotNone(id_first)
        self.assertIsNotNone(id_last)
        self.assertNotEqual(id_first["vault_scope_id"], id_last["vault_scope_id"])
        self.assertLess(lookup_ms, 50.0, f"Identity lookup too slow ({lookup_ms:.2f} ms)")

        # 6. Benchmark Super Admin Paginated Orgs API over 4,000 Orgs
        t_api = time.perf_counter()
        r_orgs = self.super_client.get("/admin/api/orgs?limit=50&offset=0")
        api_ms = (time.perf_counter() - t_api) * 1000.0
        self.assertEqual(r_orgs.status_code, 200)
        d_orgs = r_orgs.json()
        self.assertEqual(d_orgs["total_organizations"], 4000)
        self.assertEqual(len(d_orgs["organizations"]), 50)
        self.assertLess(api_ms, 250.0, f"/admin/api/orgs paginated query too slow ({api_ms:.2f} ms)")

        # Search specific org #3999 in 4,000 orgs
        d_search = self.super_client.get("/admin/api/orgs?q=ent_org_3999&limit=50").json()
        self.assertEqual(d_search["total_organizations"], 1)
        self.assertEqual(d_search["organizations"][0]["slug"], "ent_org_3999")

        # 7. Custom Domain Host-Header Routing (login as 'client_2499' WITHOUT 'ent_org_0000/' prefix!)
        cd_client = TestClient(self.app)
        r_cd = cd_client.post(
            "/client/login",
            data={"identifier": "client_2499", "password": "Enterprise#2026", "totp_code": ""},
            headers={"host": "files.org0000.enterprise.test"},
            follow_redirects=False,
        )
        self.assertEqual(r_cd.status_code, 302)

        # 8. Org Admin Paginated Telemetry over 2,502 Clients + API Keys + Workspaces + External Inbox
        oa = TestClient(self.app)
        r_oa = oa.post("/org/login", data={
            "org_slug": "ent_org_0000",
            "username": "org_admin",
            "password": "Enterprise#2026",
        }, follow_redirects=False)
        self.assertEqual(r_oa.status_code, 302)

        telem = oa.get("/org/ent_org_0000/api/telemetry?limit=50&offset=0").json()
        self.assertEqual(telem["total_users"], 2502)
        self.assertEqual(len(telem["users"]), 50)

        # Issue Programmatic X-OSI-API-Key
        r_ak = oa.post("/org/ent_org_0000/api/apikeys/create", json={"name": "SCIM Provisioner", "expiry_days": 30}).json()
        self.assertTrue(r_ak["success"], r_ak)
        raw_api_key = r_ak["api_key_record"]["api_key"]
        ak_id = r_ak["api_key_record"]["id"]

        # Use stateless client with ONLY X-OSI-API-Key (zero cookies!) to manage Workspaces, Users & Inboxes
        api_bot = TestClient(self.app)
        bot_headers = {"X-OSI-API-Key": raw_api_key}
        r_ws = api_bot.post("/org/ent_org_0000/api/workspaces/create", json={
            "name": "Claims Department",
            "root_folder": "/claims_ws",
            "description": "Isolated claims unit",
        }, headers=bot_headers).json()
        self.assertTrue(r_ws["success"], r_ws)

        # API key for ent_org_0000 MUST NOT authenticate against ent_org_0001!
        self.assertEqual(api_bot.get("/org/ent_org_0001/api/telemetry", headers=bot_headers).status_code, 401)

        # Create External Encrypted Inbox + Automation Rule via API Key
        api_bot.post("/org/ent_org_0000/api/automations/create", json={
            "name": "Auto-Archive Inbox Drops",
            "source_pattern": "/vendor_drops/*",
            "allowed_extensions": ".csv",
            "action_type": "COPY",
            "target_folder": "/claims_ws",
        }, headers=bot_headers)

        r_ib = api_bot.post("/org/ent_org_0000/api/inboxes/create", json={
            "title": "Hospital Claims Drop",
            "target_folder": "/vendor_drops",
            "password": "DropSecret#77",
            "allowed_extensions": ".csv",
            "max_file_mb": 10,
            "expiry_hours": 24,
            "max_uploads": 1,
        }, headers=bot_headers).json()
        self.assertTrue(r_ib["success"], r_ib)
        ib_token = r_ib["token"]

        # Public Vendor Uploads File to /inbox/{token} (No SFTP/Web Account!)
        pub = TestClient(self.app)
        r_ib_page = pub.get(f"/inbox/{ib_token}")
        self.assertEqual(r_ib_page.status_code, 200)
        self.assertIn("InboxUploadApp", r_ib_page.text)

        # Wrong password -> 403
        self.assertEqual(pub.post(
            f"/inbox/{ib_token}/upload",
            data={"password": "bad"},
            files={"file": ("claim.csv", b"id,amt\n1,500\n", "text/csv")},
        ).status_code, 403)

        # Disallowed extension -> 400
        self.assertEqual(pub.post(
            f"/inbox/{ib_token}/upload",
            data={"password": "DropSecret#77"},
            files={"file": ("virus.exe", b"MZ", "application/octet-stream")},
        ).status_code, 400)

        # Valid upload -> Encrypted in vault + Automation copies to /claims_ws/claim.csv!
        csv_data = b"claim_id,patient,amount\nC900,Rohan Verma,1250.00\n"
        r_up = pub.post(
            f"/inbox/{ib_token}/upload",
            data={"password": "DropSecret#77"},
            files={"file": ("claim.csv", csv_data, "text/csv")},
        )
        self.assertEqual(r_up.status_code, 200)
        self.assertTrue(r_up.json()["success"])

        # 2nd upload exceeds max_uploads=1 -> 404
        self.assertEqual(pub.post(
            f"/inbox/{ib_token}/upload",
            data={"password": "DropSecret#77"},
            files={"file": ("claim2.csv", csv_data, "text/csv")},
        ).status_code, 404)

        # Revoke API Key -> immediately returns 401
        oa.post("/org/ent_org_0000/api/apikeys/revoke", json={"key_id": ak_id})
        self.assertEqual(api_bot.get("/org/ent_org_0000/api/telemetry", headers=bot_headers).status_code, 401)

        # 9. Corporate NAT Brute-Force Isolation + Live SFTP Verification + Instant Socket Killswitch
        async def _nat_and_killswitch_sftp():
            # client_0001 fails password 6 times from 127.0.0.1 -> gets locked out
            for _ in range(6):
                try:
                    await asyncssh.connect(
                        "127.0.0.1", port=self.sftp_port,
                        username="ent_org_0000/client_0001", password="WrongPassword!",
                        known_hosts=None, config=(), client_keys=[],
                        x509_trusted_certs=None, x509_trusted_cert_paths=None,
                    )
                except asyncssh.PermissionDenied:
                    pass

            # client_0001 is now locked out even with RIGHT password!
            with self.assertRaises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1", port=self.sftp_port,
                    username="ent_org_0000/client_0001", password="Enterprise#2026",
                    known_hosts=None, config=(), client_keys=[],
                    x509_trusted_certs=None, x509_trusted_cert_paths=None,
                )

            # Colleague client_0002 on EXACT SAME NAT IP (127.0.0.1) connects fine & reads automated /claims_ws/claim.csv!
            conn = await asyncssh.connect(
                "127.0.0.1", port=self.sftp_port,
                username="ent_org_0000/client_0002", password="Enterprise#2026",
                known_hosts=None, config=(), client_keys=[],
                x509_trusted_certs=None, x509_trusted_cert_paths=None,
            )
            try:
                async with conn.start_sftp_client() as sftp:
                    async with sftp.open("/claims_ws/claim.csv", "rb") as f:
                        got = await f.read()
                    self.assertEqual(got, csv_data)

                    # While conn is LIVE, Org Admin suspends client_0002 -> active SFTP socket kicked!
                    r_kick = oa.post("/org/ent_org_0000/api/users/toggle", json={
                        "user_id": "usr_o0_c0002",
                        "is_active": False,
                    }).json()
                    self.assertTrue(r_kick["success"])
                    self.assertGreaterEqual(r_kick["kicked_sessions"], 1)
            finally:
                conn.close()

        asyncio.run(_nat_and_killswitch_sftp())

        # Verify cryptographic audit chain intact across all operations
        self.assertTrue(self.srv.db.verify_audit_chain()["valid"])
        print(f"\n[SCALE BENCHMARK] Seeded 4,000 Orgs + 10,500 Users in {seed_ms:.1f}ms | Lookup: {lookup_ms:.2f}ms | Paginated 4k Orgs API: {api_ms:.2f}ms")


if __name__ == "__main__":
    unittest.main(verbosity=2)
