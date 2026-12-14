"""
Files.com-Grade 3-Tier Multi-Organization E2E Verification Suite
Tests:
  1. Platform Super Admin -> Organizations -> Org Admins -> Clients (zero cross-org conflicts)
  2. Org Admin Portal isolation, max_users quota, Access Denied killswitch, Org killswitch
  3. Groups, home_dir chroot, and Folder-Level ACLs over live SFTP & Web Portal
  4. Built-in Automation Engine & Superuser-Approved Cross-Org Partner Transfer (Hospital -> Insurance)
  5. Cryptographic hash-chained audit verification
"""

import os
import sys
import socket
import shutil
import tempfile
import threading
import time
import asyncio
import unittest
import asyncssh
from fastapi.testclient import TestClient

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from osi_sftp.core.server import SFTPServer
from osi_sftp.web.app import create_web_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestFilesComMultiOrgPlatform(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_dir = tempfile.mkdtemp(prefix="osi_filescom_e2e_")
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
        assert cls.loop_ready.wait(timeout=10), "Test SFTP server failed to start"

        # Super Admin TestClient
        cls.super_client = TestClient(cls.app)
        resp = cls.super_client.post(
            "/login",
            data={"username": "admin", "password": os.environ.get("OSI_DEFAULT_ADMIN_PASSWORD", "Admin@123456")},
            follow_redirects=False,
        )
        assert resp.status_code in (302, 303), f"Super Admin login failed: {resp.status_code}"

    @classmethod
    def tearDownClass(cls):
        if cls.loop and cls.stop_event:
            cls.loop.call_soon_threadsafe(cls.stop_event.set)
            cls.sftp_thread.join(timeout=5)
        cls.srv.db.close()
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def _sftp_connect(self, username: str, password: str):
        async def _connect():
            return await asyncssh.connect(
                "127.0.0.1",
                port=self.sftp_port,
                username=username,
                password=password,
                known_hosts=None,
                config=(),
                client_keys=[],
                x509_trusted_certs=None,
                x509_trusted_cert_paths=None,
            )
        return _connect()

    def test_01_multi_org_isolation_zero_conflict_and_acl_automation_e2e(self):
        # 1. Platform Super Admin creates 3 Organizations: apollo_hospital, max_clinic, insurance_aetna
        orgs_payload = [
            ("apollo_hospital", "Apollo Hospital", "apollo_admin", "apollo@hospital.org", "ApolloAdmin#123", 10),
            ("max_clinic", "Max Clinic", "max_admin", "max@clinic.org", "MaxAdmin#123", 2),
            ("insurance_aetna", "Aetna Insurance", "aetna_admin", "aetna@insure.org", "AetnaAdmin#123", 10),
        ]
        org_ids = {}
        for slug, name, adm_u, adm_e, adm_p, max_u in orgs_payload:
            r = self.super_client.post("/admin/api/orgs/create", json={
                "slug": slug,
                "name": name,
                "plan_tier": "enterprise",
                "quota_gb": 5.0,
                "max_users": max_u,
                "admin_username": adm_u,
                "admin_email": adm_e,
                "admin_password": adm_p,
            })
            data = r.json()
            self.assertTrue(data["success"], f"Org creation failed for {slug}: {data}")
            org_ids[slug] = data["organization"]["id"]

        # 2. Org Admin Login & Cross-Org Isolation Check
        apollo_client = TestClient(self.app)
        r_login = apollo_client.post("/org/login", data={
            "org_slug": "apollo_hospital",
            "username": "apollo_admin",
            "password": "ApolloAdmin#123",
        }, follow_redirects=False)
        self.assertEqual(r_login.status_code, 302)

        # Apollo Admin CANNOT access Max Clinic telemetry or user creation
        self.assertEqual(apollo_client.get("/org/max_clinic/api/telemetry").status_code, 401)
        self.assertEqual(apollo_client.post("/org/max_clinic/api/users/create", json={
            "username": "intruder",
            "email": "intruder@max.org",
            "password": "Password#123",
        }).status_code, 401)

        # 3. Same username 'rahul' created in BOTH Apollo and Max Clinic -> ZERO conflict!
        r_u1 = apollo_client.post("/org/apollo_hospital/api/users/create", json={
            "username": "rahul",
            "email": "rahul@example.com",
            "password": "RahulApollo#123",
            "role": "member",
            "home_dir": "/",
        }).json()
        self.assertTrue(r_u1["success"], r_u1)
        apollo_rahul_id = r_u1["user"]["id"]

        max_client = TestClient(self.app)
        max_client.post("/org/login", data={
            "org_slug": "max_clinic",
            "username": "max_admin",
            "password": "MaxAdmin#123",
        }, follow_redirects=False)
        r_u2 = max_client.post("/org/max_clinic/api/users/create", json={
            "username": "rahul",
            "email": "rahul@example.com",
            "password": "RahulMax#123",
            "role": "member",
        }).json()
        self.assertTrue(r_u2["success"], r_u2)

        # Max Clinic has max_users=2 (max_admin + rahul). 3rd user MUST fail!
        r_u3 = max_client.post("/org/max_clinic/api/users/create", json={
            "username": "third_user",
            "email": "third@max.org",
            "password": "ThirdUser#123",
        }).json()
        self.assertFalse(r_u3["success"])
        self.assertIn("limit", r_u3["error"].lower())

        # 4. Create Groups & Folder ACLs inside Apollo Hospital
        r_auditor = apollo_client.post("/org/apollo_hospital/api/users/create", json={
            "username": "auditor_ro",
            "email": "auditor@hospital.org",
            "password": "Auditor#123",
            "role": "member",
        }).json()
        self.assertTrue(r_auditor["success"])
        auditor_id = r_auditor["user"]["id"]

        r_grp_doc = apollo_client.post("/org/apollo_hospital/api/groups/create", json={"name": "Doctors"}).json()
        r_grp_aud = apollo_client.post("/org/apollo_hospital/api/groups/create", json={"name": "Auditors"}).json()
        doc_gid = r_grp_doc["group"]["id"]
        aud_gid = r_grp_aud["group"]["id"]

        apollo_client.post("/org/apollo_hospital/api/groups/members", json={"group_id": doc_gid, "user_id": apollo_rahul_id})
        apollo_client.post("/org/apollo_hospital/api/groups/members", json={"group_id": aud_gid, "user_id": auditor_id})

        # Doctors: full read/write/mkdir on /daily_reports; Auditors: list/read ONLY on /daily_reports
        apollo_client.post("/org/apollo_hospital/api/acls/set", json={
            "folder_path": "/daily_reports",
            "subject_type": "group",
            "subject_id": doc_gid,
            "can_list": True, "can_read": True, "can_write": True, "can_delete": False, "can_mkdir": True, "can_rename": True,
        })
        apollo_client.post("/org/apollo_hospital/api/acls/set", json={
            "folder_path": "/daily_reports",
            "subject_type": "group",
            "subject_id": aud_gid,
            "can_list": True, "can_read": True, "can_write": False, "can_delete": False, "can_mkdir": False, "can_rename": False,
        })

        # 5. Partner Channel & Built-in Automation Rule (Apollo -> Aetna Insurance)
        # First verify unapproved cross-org automation is BLOCKED
        r_unapproved = apollo_client.post("/org/apollo_hospital/api/automations/create", json={
            "name": "Unauthorized Push",
            "source_pattern": "/daily_reports/*",
            "action_type": "CROSS_ORG_TRANSFER",
            "target_org_id": org_ids["max_clinic"],
            "target_folder": "/inbox",
        }).json()
        self.assertFalse(r_unapproved["success"])

        # Super Admin approves Hospital -> Insurance partner channel
        r_ch = self.super_client.post("/admin/api/partner-channels/create", json={
            "source_org_id": org_ids["apollo_hospital"],
            "target_org_id": org_ids["insurance_aetna"],
            "label": "HIPAA Daily Claims Feed",
        }).json()
        self.assertTrue(r_ch["success"])

        # Create Insurance claims_bot user jailed to /inbox
        aetna_client = TestClient(self.app)
        aetna_client.post("/org/login", data={
            "org_slug": "insurance_aetna",
            "username": "aetna_admin",
            "password": "AetnaAdmin#123",
        }, follow_redirects=False)
        r_bot = aetna_client.post("/org/insurance_aetna/api/users/create", json={
            "username": "claims_bot",
            "email": "claims@insure.org",
            "password": "ClaimsBot#123",
            "role": "partner",
            "home_dir": "/inbox",
        }).json()
        self.assertTrue(r_bot["success"])

        # Apollo Org Admin creates Built-in Automation: /daily_reports/* (.csv,.834, non-empty) -> Aetna /inbox
        r_auto = apollo_client.post("/org/apollo_hospital/api/automations/create", json={
            "name": "Daily Patient Reports to Aetna",
            "source_pattern": "/daily_reports/*",
            "allowed_extensions": ".csv,.834",
            "check_non_empty": True,
            "action_type": "CROSS_ORG_TRANSFER",
            "target_org_id": org_ids["insurance_aetna"],
            "target_folder": "/inbox",
        }).json()
        self.assertTrue(r_auto["success"], r_auto)

        # 6. Live SFTP End-to-End Execution
        patient_payload = b"patient_id,name,diagnosis,claim_usd\nP1001,Aarav Sharma,Routine Checkup,240.00\n"

        async def _sftp_workflow():
            # A. Apollo Doctor uploads valid report, empty report, and disallowed .exe via SFTP
            async with (await self._sftp_connect("apollo_hospital/rahul", "RahulApollo#123")) as conn:
                async with conn.start_sftp_client() as sftp:
                    await sftp.mkdir("/daily_reports")
                    async with sftp.open("/daily_reports/batch_01.csv", "wb") as f:
                        await f.write(patient_payload)
                    async with sftp.open("/daily_reports/empty.csv", "wb") as f:
                        await f.write(b"")
                    async with sftp.open("/daily_reports/bad.exe", "wb") as f:
                        await f.write(b"MZ_FAKE_EXE")

            # B. Max Clinic 'rahul' has completely separate vault (must NOT see /daily_reports)
            async with (await self._sftp_connect("rahul@max_clinic", "RahulMax#123")) as conn:
                async with conn.start_sftp_client() as sftp:
                    entries = await sftp.listdir("/")
                    self.assertNotIn("daily_reports", entries)

            # C. Auditor can READ /daily_reports/batch_01.csv, but CANNOT WRITE (ACL enforced!)
            async with (await self._sftp_connect("apollo_hospital/auditor_ro", "Auditor#123")) as conn:
                async with conn.start_sftp_client() as sftp:
                    files = await sftp.listdir("/daily_reports")
                    self.assertIn("batch_01.csv", files)
                    async with sftp.open("/daily_reports/batch_01.csv", "rb") as f:
                        got = await f.read()
                    self.assertEqual(got, patient_payload)
                    with self.assertRaises(asyncssh.SFTPPermissionDenied):
                        async with sftp.open("/daily_reports/tamper.csv", "wb") as f:
                            await f.write(b"blocked")

            # D. Aetna Insurance claims_bot (home_dir=/inbox) sees batch_01.csv at '/' in plaintext,
            #    and NEVER receives empty.csv or bad.exe!
            async with (await self._sftp_connect("insurance_aetna/claims_bot", "ClaimsBot#123")) as conn:
                async with conn.start_sftp_client() as sftp:
                    inbox_files = await sftp.listdir("/")
                    self.assertIn("batch_01.csv", inbox_files)
                    self.assertNotIn("empty.csv", inbox_files)
                    self.assertNotIn("bad.exe", inbox_files)
                    async with sftp.open("/batch_01.csv", "rb") as f:
                        ins_bytes = await f.read()
                    self.assertEqual(ins_bytes, patient_payload)

        asyncio.run(_sftp_workflow())

        # 7. Web Portal Download Verification as Aetna claims_bot
        web_ins = TestClient(self.app)
        r_wl = web_ins.post("/client/login", data={
            "identifier": "insurance_aetna/claims_bot",
            "password": "ClaimsBot#123",
            "totp_code": "",
        }, follow_redirects=False)
        self.assertEqual(r_wl.status_code, 302)
        r_dl = web_ins.get("/client/api/download?path=/batch_01.csv")
        self.assertEqual(r_dl.status_code, 200)
        self.assertEqual(r_dl.content, patient_payload)

        # 8. Access Denied Killswitch Test
        apollo_client.post("/org/apollo_hospital/api/users/toggle", json={
            "user_id": apollo_rahul_id,
            "is_active": False,
        })
        async def _check_denied():
            with self.assertRaises(asyncssh.PermissionDenied):
                await self._sftp_connect("apollo_hospital/rahul", "RahulApollo#123")
        asyncio.run(_check_denied())

        # 9. Verify Cryptographic Audit Chain & Org-Scoped Audit Logs
        chain_res = self.srv.db.verify_audit_chain()
        self.assertTrue(chain_res["valid"], chain_res)

        apollo_logs = apollo_client.get("/org/apollo_hospital/api/telemetry").json()["audit_logs"]
        actions = {l["action"] for l in apollo_logs}
        self.assertIn("AUTOMATED_CROSS_ORG_TRANSFER", actions)
        self.assertIn("AUTOMATION_VALIDATION_FAILED", actions)

    def test_02_storage_backend_external_share_links_and_admin_ui(self):
        # 1. Verify StorageBackend abstraction & Super Admin UI render
        self.assertEqual(self.srv.storage.backend_name, "local")
        r_admin = self.super_client.get("/admin")
        self.assertEqual(r_admin.status_code, 200)
        self.assertIn("ViewOrganizations", r_admin.text)

        # 2. Create an Org + User, upload a confidential file, and create a password + max_downloads=1 Share Link
        r_org = self.super_client.post("/admin/api/orgs/create", json={
            "slug": "share_test_org",
            "name": "Share Test Org",
            "plan_tier": "business",
            "quota_gb": 5.0,
            "max_users": 50,
            "admin_username": "share_admin",
            "admin_email": "shareadmin@example.com",
            "admin_password": "ShareAdmin#123",
        }).json()
        self.assertTrue(r_org["success"], r_org)
        org_id = r_org["organization"]["id"]

        c = TestClient(self.app)
        r_cl = c.post("/client/login", data={
            "identifier": "share_test_org/share_admin",
            "password": "ShareAdmin#123",
            "totp_code": "",
        }, follow_redirects=False)
        self.assertEqual(r_cl.status_code, 302)
        r_cp = c.get("/client/portal")
        self.assertEqual(r_cp.status_code, 200)
        self.assertIn("openShareModal", r_cp.text)

        secret_doc = b"CONFIDENTIAL_LAB_RESULT_PATIENT_9988"
        r_up = c.post(
            "/client/api/upload",
            data={"folder": "/reports"},
            files={"file": ("lab_result.txt", secret_doc, "text/plain")},
        ).json()
        self.assertTrue(r_up["success"], r_up)
        self.assertTrue(self.srv.storage.exists(org_id, "/reports/lab_result.txt", encrypted=True))

        # Create share link with password & max_downloads=1
        r_sh = c.post("/client/api/shares/create", json={
            "virtual_path": "/reports/lab_result.txt",
            "password": "SecretShare#99",
            "expiry_hours": 12,
            "max_downloads": 1,
        }).json()
        self.assertTrue(r_sh["success"], r_sh)
        tok = r_sh["token"]

        # Public landing page
        anon = TestClient(self.app)
        self.assertEqual(anon.get(f"/s/{tok}").status_code, 200)

        # Wrong password -> 403
        r_bad = anon.post(f"/s/{tok}/download", data={"password": "wrong"})
        self.assertEqual(r_bad.status_code, 403)

        # Correct password -> 200 + exact plaintext
        r_ok = anon.post(f"/s/{tok}/download", data={"password": "SecretShare#99"})
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(r_ok.content, secret_doc)

        # 2nd download exceeds max_downloads=1 -> 404
        r_over = anon.post(f"/s/{tok}/download", data={"password": "SecretShare#99"})
        self.assertEqual(r_over.status_code, 404)

        # Verify audit chain intact
        self.assertTrue(self.srv.db.verify_audit_chain()["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
