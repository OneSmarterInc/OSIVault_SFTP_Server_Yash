"""
Principal Staff QA & AppSec Adversarial Suite — Files.com Cross-Verification
Tests subtle edge cases caught during deep code audit:
  1. SFTP DIR_RENAME metadata sync for org_users + prefix-collision safety (/dir vs /dir_extra)
  2. Exact plaintext overwrite quota math (usage_fn + existing_size_fn parity)
  3. Zero metadata leakage on Web Portal for Folder ACL-restricted folders/files
  4. Cross-user Share Link Revoke IDOR defense inside same Org
  5. Atomic Org creation rollback when initial Org Admin validation fails
  6. Files.com multi-group union permission layering over live SFTP
"""

import os
import sys
import socket
import shutil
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


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestQAFilesComAdversarial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_dir = tempfile.mkdtemp(prefix="osi_qa_adv_")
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

    def test_01_atomic_org_rollback_and_dir_rename_metadata_sync(self):
        # 1. Fail admin_create_org with weak password -> slug MUST NOT be orphaned
        r_fail = self.super_client.post("/admin/api/orgs/create", json={
            "slug": "rollback_org",
            "name": "Rollback Org",
            "plan_tier": "enterprise",
            "quota_gb": 5.0,
            "max_users": 50,
            "admin_username": "rb_admin",
            "admin_email": "rb@example.com",
            "admin_password": "123",
        }).json()
        self.assertFalse(r_fail["success"])
        self.assertIsNone(self.srv.db.orgs.get_organization_by_slug("rollback_org"))

        # Retrying same slug with valid password succeeds!
        r_ok = self.super_client.post("/admin/api/orgs/create", json={
            "slug": "rollback_org",
            "name": "Rollback Org",
            "plan_tier": "enterprise",
            "quota_gb": 5.0,
            "max_users": 50,
            "admin_username": "rb_admin",
            "admin_email": "rb@example.com",
            "admin_password": "ValidAdmin#123",
        }).json()
        self.assertTrue(r_ok["success"], r_ok)

        # 2. SFTP DIR_RENAME updates org_file_metadata cleanly without touching sibling prefix
        async def _sftp_dir_rename():
            async with await asyncssh.connect(
                "127.0.0.1", port=self.sftp_port,
                username="rollback_org/rb_admin", password="ValidAdmin#123",
                known_hosts=None, config=(), client_keys=[],
                x509_trusted_certs=None, x509_trusted_cert_paths=None,
            ) as conn:
                async with conn.start_sftp_client() as sftp:
                    await sftp.mkdir("/alpha")
                    await sftp.mkdir("/alpha_keep")
                    async with sftp.open("/alpha/report.txt", "wb") as f:
                        await f.write(b"MOVED_REPORT_BYTES")
                    async with sftp.open("/alpha_keep/stay.txt", "wb") as f:
                        await f.write(b"UNTOUCHED_BYTES")
                    await sftp.rename("/alpha", "/beta")

        asyncio.run(_sftp_dir_rename())

        web = TestClient(self.app)
        web.post("/client/login", data={
            "identifier": "rollback_org/rb_admin",
            "password": "ValidAdmin#123",
            "totp_code": "",
        }, follow_redirects=False)

        # Moved file downloadable at /beta/report.txt, stale path 404, sibling untouched!
        r_old = web.get("/client/api/download?path=/alpha/report.txt")
        self.assertEqual(r_old.status_code, 404)
        r_new = web.get("/client/api/download?path=/beta/report.txt")
        self.assertEqual(r_new.status_code, 200)
        self.assertEqual(r_new.content, b"MOVED_REPORT_BYTES")
        r_sib = web.get("/client/api/download?path=/alpha_keep/stay.txt")
        self.assertEqual(r_sib.status_code, 200)
        self.assertEqual(r_sib.content, b"UNTOUCHED_BYTES")

    def test_02_exact_overwrite_quota_and_acl_leakage_and_idor_and_group_union(self):
        # Create Org with tight 2000-byte quota
        r_org = self.super_client.post("/admin/api/orgs/create", json={
            "slug": "strict_qa_org",
            "name": "Strict QA Org",
            "plan_tier": "custom",
            "quota_gb": 1.0,
            "max_users": 50,
            "admin_username": "qa_admin",
            "admin_email": "qaadmin@example.com",
            "admin_password": "QaAdmin#123",
        }).json()
        self.assertTrue(r_org["success"])
        org_id = r_org["organization"]["id"]
        self.srv.db.orgs.update_organization_settings(org_id=org_id, quota_bytes=2000)

        oa = TestClient(self.app)
        oa.post("/org/login", data={"org_slug": "strict_qa_org", "username": "qa_admin", "password": "QaAdmin#123"}, follow_redirects=False)

        ua = oa.post("/org/strict_qa_org/api/users/create", json={
            "username": "user_a", "email": "ua@example.com", "password": "UserAPass#123",
        }).json()["user"]
        ub = oa.post("/org/strict_qa_org/api/users/create", json={
            "username": "user_b", "email": "ub@example.com", "password": "UserBPass#123",
        }).json()["user"]

        # Groups & Folder ACLs:
        # /secret_hr -> ONLY user_a (user_b MUST NOT see filenames in Web Portal!)
        oa.post("/org/strict_qa_org/api/acls/set", json={
            "folder_path": "/secret_hr", "subject_type": "user", "subject_id": ua["id"],
            "can_list": True, "can_read": True, "can_write": True, "can_delete": True, "can_mkdir": True, "can_rename": True,
        })
        # Multi-group union on /layered for user_b: Group_RO (list+read) + Group_WO (write)
        g_ro = oa.post("/org/strict_qa_org/api/groups/create", json={"name": "Readers"}).json()["group"]
        g_wo = oa.post("/org/strict_qa_org/api/groups/create", json={"name": "Writers"}).json()["group"]
        oa.post("/org/strict_qa_org/api/groups/members", json={"group_id": g_ro["id"], "user_id": ub["id"]})
        oa.post("/org/strict_qa_org/api/groups/members", json={"group_id": g_wo["id"], "user_id": ub["id"]})
        oa.post("/org/strict_qa_org/api/acls/set", json={
            "folder_path": "/layered", "subject_type": "group", "subject_id": g_ro["id"],
            "can_list": True, "can_read": True, "can_write": False,
        })
        oa.post("/org/strict_qa_org/api/acls/set", json={
            "folder_path": "/layered", "subject_type": "group", "subject_id": g_wo["id"],
            "can_list": False, "can_read": False, "can_write": True,
        })

        # Setup files & test Quota Overwrite + Multi-Group Union
        wa = TestClient(self.app)
        wa.post("/client/login", data={"identifier": "strict_qa_org/user_a", "password": "UserAPass#123", "totp_code": ""}, follow_redirects=False)

        # Create /secret_hr and upload 1500B file (uses 1500 / 2000 quota)
        wa.post("/client/api/mkdir", json={"folder_path": "/secret_hr"})
        r_1500 = wa.post("/client/api/upload", data={"folder": "/secret_hr"}, files={"file": ("salaries.txt", b"S" * 1500, "text/plain")}).json()
        self.assertTrue(r_1500["success"], r_1500)

        # Overwrite /secret_hr/salaries.txt with 1800B -> MUST succeed (1800 <= 2000)
        r_1800 = wa.post("/client/api/upload", data={"folder": "/secret_hr"}, files={"file": ("salaries.txt", b"X" * 1800, "text/plain")}).json()
        self.assertTrue(r_1800["success"], r_1800)

        # New file /public/hello.txt (100B) -> 1800 + 100 = 1900 <= 2000 -> succeeds
        wa.post("/client/api/mkdir", json={"folder_path": "/public"})
        r_pub = wa.post("/client/api/upload", data={"folder": "/public"}, files={"file": ("hello.txt", b"H" * 100, "text/plain")}).json()
        self.assertTrue(r_pub["success"], r_pub)

        # Exceeding remaining 100B quota with 300B file -> MUST be rejected!
        r_over = wa.post("/client/api/upload", data={"folder": "/public"}, files={"file": ("too_big.txt", b"B" * 300, "text/plain")}).json()
        self.assertFalse(r_over["success"])

        # Web Portal Metadata Leakage Check as user_b:
        wb = TestClient(self.app)
        wb.post("/client/login", data={"identifier": "strict_qa_org/user_b", "password": "UserBPass#123", "totp_code": ""}, follow_redirects=False)
        portal_html = wb.get("/client/portal").text
        self.assertIn("hello.txt", portal_html)
        self.assertNotIn("salaries.txt", portal_html)
        self.assertNotIn("secret_hr", portal_html)

        # user_b blocked from sharing or downloading /secret_hr/salaries.txt
        self.assertEqual(wb.get("/client/api/download?path=/secret_hr/salaries.txt").status_code, 403)
        r_sh_blk = wb.post("/client/api/shares/create", json={"virtual_path": "/secret_hr/salaries.txt"}).json()
        self.assertFalse(r_sh_blk["success"])

        # Share Link Revoke IDOR Defense: user_a shares /public/hello.txt; user_b CANNOT revoke it!
        sh = wa.post("/client/api/shares/create", json={"virtual_path": "/public/hello.txt"}).json()
        self.assertTrue(sh["success"])
        tok = sh["token"]
        self.assertFalse(wb.post("/client/api/shares/revoke", json={"token": tok}).json()["success"])
        self.assertEqual(TestClient(self.app).get(f"/s/{tok}").status_code, 200)
        # Owner user_a CAN revoke it -> then /s/{tok} returns 404
        self.assertTrue(wa.post("/client/api/shares/revoke", json={"token": tok}).json()["success"])
        self.assertEqual(TestClient(self.app).get(f"/s/{tok}").status_code, 404)

        # Multi-group union over SFTP: qa_admin creates /layered; user_b can BOTH write AND read/list!
        async def _group_union_sftp():
            async with await asyncssh.connect(
                "127.0.0.1", port=self.sftp_port,
                username="strict_qa_org/qa_admin", password="QaAdmin#123",
                known_hosts=None, config=(), client_keys=[],
                x509_trusted_certs=None, x509_trusted_cert_paths=None,
            ) as c_adm:
                async with c_adm.start_sftp_client() as sftp:
                    await sftp.mkdir("/layered")

            async with await asyncssh.connect(
                "127.0.0.1", port=self.sftp_port,
                username="strict_qa_org/user_b", password="UserBPass#123",
                known_hosts=None, config=(), client_keys=[],
                x509_trusted_certs=None, x509_trusted_cert_paths=None,
            ) as c_ub:
                async with c_ub.start_sftp_client() as sftp:
                    async with sftp.open("/layered/union.txt", "wb") as f:
                        await f.write(b"UNION_OK")
                    self.assertIn("union.txt", await sftp.listdir("/layered"))
                    async with sftp.open("/layered/union.txt", "rb") as f:
                        self.assertEqual(await f.read(), b"UNION_OK")

        asyncio.run(_group_union_sftp())
        self.assertTrue(self.srv.db.verify_audit_chain()["valid"])

    def test_03_org_admin_full_console_operations(self):
        # Create primary org + secondary org (for cross-org kick isolation check)
        r_org1 = self.super_client.post("/admin/api/orgs/create", json={
            "slug": "console_pro",
            "name": "Console Pro Corp",
            "plan_tier": "enterprise",
            "quota_gb": 5.0,
            "max_users": 100,
            "admin_username": "cadmin",
            "admin_email": "cadmin@consolepro.com",
            "admin_password": "ConsoleAdmin#123",
        }).json()
        self.assertTrue(r_org1["success"], r_org1)

        r_org2 = self.super_client.post("/admin/api/orgs/create", json={
            "slug": "other_org",
            "name": "Other Org",
            "plan_tier": "enterprise",
            "quota_gb": 5.0,
            "max_users": 50,
            "admin_username": "oadmin",
            "admin_email": "oadmin@other.com",
            "admin_password": "OtherAdmin#123",
        }).json()
        self.assertTrue(r_org2["success"], r_org2)

        oa = TestClient(self.app)
        oa.post("/org/login", data={"org_slug": "console_pro", "username": "cadmin", "password": "ConsoleAdmin#123"}, follow_redirects=False)

        oa2 = TestClient(self.app)
        oa2.post("/org/login", data={"org_slug": "other_org", "username": "oadmin", "password": "OtherAdmin#123"}, follow_redirects=False)

        # 1. Verify Console HTML renders cleanly with React component & new sections
        dash_html = oa.get("/org/console_pro/admin").text
        self.assertIn("OrgAdminApp", dash_html)
        self.assertIn("Vault Files & Shares", dash_html)
        self.assertIn("verifyAuditChain", dash_html)
        self.assertIn("openUserSshModal", dash_html)

        # 2. Automation + In-Console File Explorer (mkdir, upload + automation, list, download, delete)
        r_auto = oa.post("/org/console_pro/api/automations/create", json={
            "name": "Copy Leads to Archive",
            "source_pattern": "/console_inbox/*.txt",
            "action_type": "COPY",
            "target_folder": "/archive",
        }).json()
        self.assertTrue(r_auto["success"], r_auto)

        self.assertTrue(oa.post("/org/console_pro/api/files/mkdir", json={"folder_path": "/console_inbox"}).json()["success"])
        self.assertTrue(oa.post("/org/console_pro/api/files/mkdir", json={"folder_path": "/archive"}).json()["success"])

        up = oa.post(
            "/org/console_pro/api/files/upload",
            data={"folder": "/console_inbox"},
            files={"file": ("lead.txt", b"CONSOLE_SECRET_DATA", "text/plain")},
        ).json()
        self.assertTrue(up["success"], up)

        files_res = oa.get("/org/console_pro/api/files").json()
        vpaths = [f["virtual_path"] for f in files_res["files"]]
        self.assertIn("/console_inbox/lead.txt", vpaths)
        self.assertIn("/archive/lead.txt", vpaths)
        self.assertIn("/console_inbox", files_res["folders"])

        dl = oa.get("/org/console_pro/api/files/download?path=/archive/lead.txt")
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.content, b"CONSOLE_SECRET_DATA")

        del_res = oa.post("/org/console_pro/api/files/delete", json={"virtual_path": "/console_inbox/lead.txt"}).json()
        self.assertTrue(del_res["success"], del_res)
        files_after = [f["virtual_path"] for f in oa.get("/org/console_pro/api/files").json()["files"]]
        self.assertNotIn("/console_inbox/lead.txt", files_after)

        # 3. Share Links Create + Download + Telemetry + Revoke
        sh = oa.post("/org/console_pro/api/shares/create", json={
            "virtual_path": "/archive/lead.txt", "expiry_hours": 12, "max_downloads": 5,
        }).json()
        self.assertTrue(sh["success"], sh)
        tok = sh["token"]
        self.assertEqual(TestClient(self.app).get(f"/s/{tok}").status_code, 200)
        self.assertEqual(TestClient(self.app).post(f"/s/{tok}/download").content, b"CONSOLE_SECRET_DATA")

        # Group membership creation + telemetry verification
        bot = oa.post("/org/console_pro/api/users/create", json={
            "username": "bot_svc", "email": "bot@consolepro.com", "password": "BotSvcPass#123",
        }).json()["user"]
        grp = oa.post("/org/console_pro/api/groups/create", json={"name": "Bots"}).json()["group"]
        self.assertTrue(oa.post("/org/console_pro/api/groups/members", json={"group_id": grp["id"], "user_id": bot["id"]}).json()["success"])

        tel = oa.get("/org/console_pro/api/telemetry").json()
        self.assertTrue(any(s["token"] == tok for s in tel["share_links"]))
        self.assertTrue(any(gm["group_id"] == grp["id"] and gm["user_id"] == bot["id"] for gm in tel["group_members"]))

        # Remove group member + verify removed
        self.assertTrue(oa.post("/org/console_pro/api/groups/members", json={"group_id": grp["id"], "user_id": bot["id"], "action": "remove"}).json()["success"])
        tel2 = oa.get("/org/console_pro/api/telemetry").json()
        self.assertFalse(any(gm["group_id"] == grp["id"] and gm["user_id"] == bot["id"] for gm in tel2["group_members"]))

        # Revoke share link
        self.assertTrue(oa.post("/org/console_pro/api/shares/revoke", json={"token": tok}).json()["success"])
        self.assertEqual(TestClient(self.app).get(f"/s/{tok}").status_code, 404)

        # 4. User SSH Key Management + Passwordless SFTP Auth + Org Session Kick Isolation
        priv_key = asyncssh.generate_private_key("ssh-ed25519")
        pub_str = priv_key.export_public_key().decode("utf-8").strip()
        add_k = oa.post(f"/org/console_pro/api/users/{bot['id']}/keys/add", json={
            "key_title": "CI Deploy Key", "public_key": pub_str,
        }).json()
        self.assertTrue(add_k["success"], add_k)
        keys_list = oa.get(f"/org/console_pro/api/users/{bot['id']}/keys").json()["keys"]
        self.assertEqual(len(keys_list), 1)
        self.assertEqual(keys_list[0]["key_title"], "CI Deploy Key")

        async def _sftp_key_and_kick():
            async with await asyncssh.connect(
                "127.0.0.1", port=self.sftp_port,
                username="console_pro/bot_svc",
                known_hosts=None, config=(), client_keys=[priv_key],
                x509_trusted_certs=None, x509_trusted_cert_paths=None,
            ) as conn:
                async with conn.start_sftp_client() as sftp:
                    self.assertIn("archive", await sftp.listdir("/"))
                # Inspect active org sessions and verify cross-org kick fails while same-org kick succeeds
                tel_live = oa.get("/org/console_pro/api/telemetry").json()
                bot_sessions = [s for s in tel_live["active_sessions"] if "bot_svc" in s.get("username", "")]
                self.assertGreaterEqual(len(bot_sessions), 1)
                sid = bot_sessions[0]["session_id"]

                # Other org MUST NOT be able to kick console_pro's session!
                cross_kick = oa2.post("/org/other_org/api/sessions/kick", json={"session_id": sid}).json()
                self.assertFalse(cross_kick["success"])

                # Same org Admin CAN kick it!
                same_kick = oa.post("/org/console_pro/api/sessions/kick", json={"session_id": sid}).json()
                self.assertTrue(same_kick["success"])

        asyncio.run(_sftp_key_and_kick())

        del_k = oa.post(f"/org/console_pro/api/users/{bot['id']}/keys/delete", json={"key_id": add_k["key_id"]}).json()
        self.assertTrue(del_k["success"])
        self.assertEqual(len(oa.get(f"/org/console_pro/api/users/{bot['id']}/keys").json()["keys"]), 0)

        # 5. Org IP / Webhook Settings + SSRF Protection (cloud metadata link-local blocked)
        bad_wh = oa.post("/org/console_pro/api/settings", json={
            "allowed_ips": "*", "webhook_url": "http://169.254.169.254/latest/meta-data",
        }).json()
        self.assertFalse(bad_wh["success"])
        good_wh = oa.post("/org/console_pro/api/settings", json={
            "allowed_ips": "0.0.0.0/0", "webhook_url": "https://hooks.example.com/vault",
        }).json()
        self.assertTrue(good_wh["success"])

        # 6. Audit CSV Formula Injection Protection + Chain Verify
        self.srv.db.log_event("CSV_PROBE", bot["id"], "127.0.0.1", "=CMD('calc')", org_id=r_org1["organization"]["id"])
        csv_resp = oa.get("/org/console_pro/api/audit/export.csv")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("'=CMD('calc')", csv_resp.text)
        verify_res = oa.get("/org/console_pro/api/audit/verify").json()
        self.assertTrue(verify_res["valid"], verify_res)


if __name__ == "__main__":
    unittest.main(verbosity=2)
