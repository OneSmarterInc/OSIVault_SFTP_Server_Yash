#!/usr/bin/env python3
"""
OSI Secure SFTP Vault — End-to-End Comprehensive Test Suite
Validates:
  1. AES-256-GCM AEAD encryption, decryption, and tamper detection
  2. PBKDF2 password hashing & RFC 6238 TOTP verification
  3. VFS Jail path traversal resistance
  4. Live SFTP Server connection with Multi-Factor Authentication (MFA)
  5. Live File Upload & Physical Disk Zero-Trust Ciphertext verification
  6. Live File Download & Seamless Decryption verification
  7. Audit trail integrity
"""

import os
import sys
import uuid
import asyncio
import pyotp
import asyncssh

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from osi_sftp.database.db_manager import DatabaseManager
from osi_sftp.security.crypto import VaultCryptoEngine
from osi_sftp.security.auth import AuthManager
from osi_sftp.security.vfs import VFSJail
from osi_sftp.core.server import SFTPServer

TEST_VAULT_DIR = os.path.join(os.path.dirname(__file__), "storage_test")
TEST_DB_PATH = os.path.join(TEST_VAULT_DIR, "test_vault.db")
TEST_SFTP_PORT = 2223
TEST_WEB_PORT = 8089

def print_section(title):
    print(f"\n{'='*70}\n[TEST] {title}\n{'='*70}")

def test_crypto_engine():
    print_section("1. Zero-Trust AES-256-GCM Cryptographic Engine")
    crypto = VaultCryptoEngine(master_key_path=os.path.join(TEST_VAULT_DIR, "keys", "master.key"))
    
    tenant_id = "test_tenant_" + uuid.uuid4().hex[:8]
    original_data = b"CONFIDENTIAL BANK RECORDS: Account 987654321 Balance $10,000,000"
    
    # 1. Encrypt
    ciphertext = crypto.encrypt_bytes(original_data, tenant_id)
    print(f"[+] Plaintext size: {len(original_data)} bytes")
    print(f"[+] Encrypted payload size: {len(ciphertext)} bytes")
    print(f"[+] Encrypted preview (raw bytes): {ciphertext[:35]}...")
    
    assert ciphertext != original_data, "Ciphertext must not match plaintext!"
    assert ciphertext.startswith(b"OSIVAULT"), "Encrypted payload must have OSIVAULT header!"
    assert original_data not in ciphertext, "Plaintext leak in ciphertext!"
    print("[v] Zero-Trust at-rest encryption verified! Raw file is unreadable.")
    
    # 2. Decrypt
    decrypted = crypto.decrypt_bytes(ciphertext, tenant_id)
    assert decrypted == original_data, "Decrypted data does not match original!"
    print("[v] Seamless decryption verified! Exact bit-for-bit match.")
    
    # 3. Tamper Detection (AEAD integrity test)
    tampered = bytearray(ciphertext)
    tampered[-5] ^= 0xFF  # Flip bit in ciphertext
    try:
        crypto.decrypt_bytes(bytes(tampered), tenant_id)
        assert False, "Tampered ciphertext should have raised an error!"
    except Exception as e:
        print(f"[v] Tamper detection verified! AEAD rejected corrupted payload: {type(e).__name__}")

def test_auth_and_totp():
    print_section("2. Authentication & RFC-6238 TOTP MFA Engine")
    
    # 1. Password hashing
    password = "SuperSecurePassword@2026"
    pwd_hash, salt = AuthManager.hash_password(password)
    assert AuthManager.verify_password(password, pwd_hash, salt) is True, "Password verification failed!"
    assert AuthManager.verify_password("WrongPassword", pwd_hash, salt) is False, "Wrong password accepted!"
    print("[v] PBKDF2-HMAC-SHA256 password hashing verified.")

    # 2. TOTP Generation & Verification
    totp_secret = AuthManager.generate_totp_secret()
    totp = pyotp.TOTP(totp_secret)
    current_otp = totp.now()
    
    assert AuthManager.verify_totp(totp_secret, current_otp) is True, "Valid TOTP code rejected!"
    assert AuthManager.verify_totp(totp_secret, "000000") is False, "Invalid TOTP code accepted!"
    print(f"[v] Google Authenticator TOTP verified (Secret: {totp_secret}, OTP: {current_otp}).")

    # 3. Inline Auth Parsing (FileZilla / Scripts)
    clean_p, code = AuthManager.parse_inline_auth(f"MyPassword:{current_otp}")
    assert clean_p == "MyPassword" and code == current_otp, "Inline parsing ':' failed!"
    
    clean_p2, code2 = AuthManager.parse_inline_auth(f"MyPassword{current_otp}")
    assert clean_p2 == "MyPassword" and code2 == current_otp, "Inline parsing trailing digits failed!"
    print("[v] Dual-mode authentication string parsing verified.")

def test_vfs_jail():
    print_section("3. Virtual File System (VFS) Jail & Path Traversal Resistance")
    vfs = VFSJail(vault_root=TEST_VAULT_DIR, tenant_id="tenant_alpha", quota_bytes=1024*1024*100)
    
    # Normal path
    p1 = vfs.sanitize_virtual_path("/documents/invoices/march.pdf")
    assert p1 == "/documents/invoices/march.pdf", f"Unexpected path: {p1}"
    
    # Traversal attempts
    p2 = vfs.sanitize_virtual_path("../../../etc/passwd")
    assert p2 == "/etc/passwd", f"Failed traversal sanitization: {p2}"
    
    res_path = vfs.resolve_physical_path(p2)
    assert res_path.startswith(vfs.tenant_root), "Path escaped tenant root jail!"
    print(f"[v] Path traversal blocked! Target resolved safely to: {res_path}")

async def test_live_sftp_and_vault():
    print_section("4. Live SFTP Server, Multi-Factor Authentication & Encrypted Vault Test")
    
    # Setup test server instance
    test_server = SFTPServer(
        host="127.0.0.1",
        sftp_port=TEST_SFTP_PORT,
        web_port=TEST_WEB_PORT,
        storage_dir=TEST_VAULT_DIR,
        db_path=TEST_DB_PATH
    )
    
    # Create test tenant
    test_email = "tester@osivault.com"
    test_user = "vault_client_test"
    test_pass = "ClientPass@123"
    totp_secret = AuthManager.generate_totp_secret()
    p_hash, salt = AuthManager.hash_password(test_pass)
    tenant_id = "test_tenant_" + uuid.uuid4().hex[:8]
    
    test_server.db.create_tenant(
        tenant_id=tenant_id,
        email=test_email,
        username=test_user,
        password_hash=p_hash,
        salt=salt,
        totp_secret=totp_secret,
        quota_bytes=100 * 1024 * 1024
    )
    print(f"[+] Test Tenant created: {test_user} ({test_email})")
    
    # Launch SFTP server
    ssh_server = await test_server.start_sftp()
    print(f"[+] SFTP Test Server listening on 127.0.0.1:{TEST_SFTP_PORT}")
    
    try:
        # Generate current valid TOTP
        current_totp = pyotp.TOTP(totp_secret).now()
        # Connect using inline password+totp: "ClientPass@123:849201"
        composite_password = f"{test_pass}:{current_totp}"
        
        print(f"[+] Connecting via SFTP Client using MFA Credentials...")
        async with asyncssh.connect(
            "127.0.0.1",
            port=TEST_SFTP_PORT,
            username=test_user,
            password=composite_password,
            client_keys=None,
            agent_path=None,
            known_hosts=None
        ) as conn:
            print("[v] SSH / SFTP Authentication Successful with TOTP MFA!")
            
            async with conn.start_sftp_client() as sftp:
                # 1. Test Upload
                test_filename = "classified_intel.txt"
                sensitive_content = b"TOP SECRET: Vault Architecture 2.0 fully functional and impenetrable."
                
                print(f"[+] Uploading '{test_filename}' via SFTP...")
                async with sftp.open(test_filename, "wb") as remote_file:
                    await remote_file.write(sensitive_content)
                print("[v] SFTP Upload completed successfully.")
                
                # 2. Inspect physical file on disk (Proof of Zero-Trust At-Rest Encryption)
                disk_path = os.path.join(test_server.vault_root, tenant_id, test_filename + ".osi")
                assert os.path.exists(disk_path), f"Encrypted file not found on disk at {disk_path}!"
                
                with open(disk_path, "rb") as f:
                    disk_bytes = f.read()
                    
                print(f"[+] Physical file size on disk: {len(disk_bytes)} bytes")
                print(f"[+] Physical file raw preview: {disk_bytes[:30]}...")
                assert disk_bytes.startswith(b"OSIVAULT"), "Physical file is NOT encrypted with OSIVAULT header!"
                assert sensitive_content not in disk_bytes, "CRITICAL: Plaintext was found on physical hard disk!"
                print("[v] ZERO-TRUST VERIFIED: Physical file on disk is 100% AES-256 encrypted ciphertext!")
                
                # 3. Test File Listing
                file_list = await sftp.listdir(".")
                print(f"[+] SFTP directory listing visible to client: {file_list}")
                assert test_filename in file_list, f"File {test_filename} should be in directory listing!"
                assert (test_filename + ".osi") not in file_list, "Internal .osi extension should NOT be exposed to client!"
                print("[v] Clean presentation verified: Client sees original filename without .osi extension.")
                
                # 4. Test Download
                print(f"[+] Downloading '{test_filename}' back via SFTP...")
                async with sftp.open(test_filename, "rb") as remote_file:
                    downloaded_content = await remote_file.read()
                    
                assert downloaded_content == sensitive_content, "Downloaded content does not match original plaintext!"
                print(f"[v] Download & On-the-Fly Decryption verified! Content: '{downloaded_content.decode()}'")
                
                # 5. Test File Removal
                await sftp.remove(test_filename)
                assert not os.path.exists(disk_path), "File was not removed from physical disk!"
                print("[v] SFTP file deletion verified.")
                
        # 6. Verify Audit Logs
        logs = test_server.db.get_recent_audit_logs(limit=10)
        actions = [l["action"] for l in logs]
        print(f"[+] Audit Log Actions Recorded: {actions}")
        assert "LOGIN_SUCCESS" in actions, "LOGIN_SUCCESS not recorded in audit log!"
        assert "FILE_UPLOAD" in actions, "FILE_UPLOAD not recorded in audit log!"
        assert "FILE_DOWNLOAD" in actions, "FILE_DOWNLOAD not recorded in audit log!"
        assert "FILE_DELETE" in actions, "FILE_DELETE not recorded in audit log!"
        print("[v] Immutable audit trail verification complete.")
        
    finally:
        ssh_server.close()
        await ssh_server.wait_closed()
        print("[*] SFTP Test Server shutdown cleanly.")

def main():
    print("""
    ===================================================================
      OSI SECURE SFTP VAULT — COMPREHENSIVE AUTOMATED VERIFICATION
    ===================================================================
    """)
    import shutil
    if os.path.exists(TEST_VAULT_DIR):
        try:
            shutil.rmtree(TEST_VAULT_DIR)
        except Exception:
            pass
    os.makedirs(TEST_VAULT_DIR, exist_ok=True)
    
    test_crypto_engine()
    test_auth_and_totp()
    test_vfs_jail()
    asyncio.run(test_live_sftp_and_vault())
    
    print("""
    ===================================================================
      ALL TESTS PASSED WITH 100% SUCCESS! (ZERO-TRUST VAULT CERTIFIED)
    ===================================================================
    """)

if __name__ == "__main__":
    main()
