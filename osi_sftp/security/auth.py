"""
OSI Secure SFTP Vault — Authentication, MFA & Access Control Engine
Handles PBKDF2-HMAC-SHA256 password hashing, RFC 6238 TOTP verification,
SSH Public Key validation, IP Whitelisting (CIDR), and multi-factor auth parsing.
"""

import io
import base64
import hashlib
import secrets
import ipaddress
import pyotp
import qrcode
import asyncssh
from typing import Tuple, Optional, List

PBKDF2_ITERATIONS = 600000

class AuthManager:
    @staticmethod
    def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
        """Hashes a password using PBKDF2-HMAC-SHA256 with 600,000 rounds."""
        if not salt:
            salt = secrets.token_hex(16)
        pwd_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            PBKDF2_ITERATIONS
        ).hex()
        return pwd_hash, salt

    @staticmethod
    def verify_password(password: str, stored_hash: str, salt: str) -> bool:
        """Verifies a plain password against the stored PBKDF2 hash using constant-time comparison."""
        test_hash, _ = AuthManager.hash_password(password, salt)
        return secrets.compare_digest(test_hash, stored_hash)

    @staticmethod
    def generate_totp_secret() -> str:
        """Generates a cryptographically secure 160-bit Base32 TOTP secret."""
        return pyotp.random_base32()

    @staticmethod
    def validate_totp_secret(secret: str) -> Tuple[bool, str]:
        """
        Validates that a submitted Base32 TOTP secret is canonical and non-degenerate
        (at least 16 Base32 characters / 80 bits and >= 6 distinct symbols).
        """
        if not secret or not isinstance(secret, str):
            return False, "TOTP secret is missing."
        clean = secret.strip().upper().replace(" ", "")
        if len(clean) < 16 or len(clean) > 128:
            return False, "TOTP secret must be between 16 and 128 Base32 characters."
        try:
            padded = clean + ("=" * ((8 - len(clean) % 8) % 8))
            raw = base64.b32decode(padded, casefold=False)
        except Exception:
            return False, "TOTP secret is not valid Base32 encoding."
        if len(raw) < 10:
            return False, "TOTP secret entropy is below 80-bit minimum."
        if len(set(clean.rstrip("="))) < 6:
            return False, "TOTP secret has insufficient character diversity."
        return True, clean

    @staticmethod
    def get_totp_uri(secret: str, email: str, issuer_name: str = "OSI Vault SFTP") -> str:
        """Generates standard otpauth:// URI for Google Authenticator / Authy."""
        totp = pyotp.TOTP(secret)
        return totp.provisioning_uri(name=email, issuer_name=issuer_name)

    @staticmethod
    def generate_totp_qr_base64(totp_uri: str) -> str:
        """Generates a base64 encoded PNG data URI of the QR code."""
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=8,
            border=2,
        )
        qr.add_data(totp_uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="#1E293B", back_color="#FFFFFF")
        
        buffer = io.BytesIO()
        img.save(buffer, format="PNG")
        encoded = base64.b64encode(buffer.getvalue()).decode("utf-8")
        return f"data:image/png;base64,{encoded}"

    @staticmethod
    def verify_totp(secret: str, code: str) -> bool:
        """
        Verifies a 6-digit TOTP code.
        Uses valid_window=1 (allows 30s forward/backward clock drift).
        """
        if not secret or not code:
            return False
        clean_code = str(code).strip()
        if not clean_code.isdigit() or len(clean_code) != 6:
            return False
        totp = pyotp.TOTP(secret)
        return totp.verify(clean_code, valid_window=1)

    @staticmethod
    def parse_inline_auth(submitted_string: str) -> Tuple[str, Optional[str]]:
        """
        Parses composite password+TOTP string used by automated SFTP scripts and FileZilla:
        Examples:
          "MyP@ssword:123456" -> ("MyP@ssword", "123456")
          "MyP@ssword@123456" -> ("MyP@ssword", "123456")
          "MyP@ssword123456"  -> ("MyP@ssword", "123456") if last 6 chars are digits
        """
        if not submitted_string:
            return "", None
        
        for sep in [":", "@"]:
            if sep in submitted_string:
                parts = submitted_string.rsplit(sep, 1)
                if len(parts) == 2 and parts[1].isdigit() and len(parts[1]) == 6:
                    return parts[0], parts[1]
        
        if len(submitted_string) > 6:
            trailing = submitted_string[-6:]
            if trailing.isdigit():
                password = submitted_string[:-6]
                return password, trailing

        return submitted_string, None

    # --- IP Whitelisting & CIDR Access Control ---
    @staticmethod
    def normalize_ip(ip_str: str) -> Optional[ipaddress._BaseAddress]:
        """Normalizes IP strings, unwrapping dual-stack IPv4-mapped IPv6 (::ffff:a.b.c.d)."""
        if not ip_str:
            return None
        clean_ip = ip_str.strip()
        if clean_ip in ("testclient", "localhost"):
            clean_ip = "127.0.0.1"
        # Strip IPv6 zone index if present (e.g. fe80::1%eth0)
        if "%" in clean_ip:
            clean_ip = clean_ip.split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                return ip_obj.ipv4_mapped
            return ip_obj
        except ValueError:
            return None

    @staticmethod
    def validate_ip_whitelist(client_ip: str, allowed_ips_rule: str) -> bool:
        """
        Validates if client_ip satisfies the tenant's IP access rules.
        Supports:
          - '*' (Wildcard: allow all)
          - Single IP: '192.168.1.100', '::1', '::ffff:192.168.1.100'
          - Comma separated list: '127.0.0.1, 10.0.0.5, 192.168.1.50'
          - CIDR Subnet masks: '192.168.1.0/24', '10.0.0.0/8'
        """
        if not allowed_ips_rule or allowed_ips_rule.strip() == "*":
            return True

        ip_obj = AuthManager.normalize_ip(client_ip)
        if ip_obj is None:
            return False

        is_loopback = ip_obj.is_loopback
        rules = [r.strip() for r in allowed_ips_rule.split(",") if r.strip()]
        for rule in rules:
            if rule == "*":
                return True
            try:
                if "/" in rule:
                    network = ipaddress.ip_network(rule, strict=False)
                    if ip_obj.version == network.version and ip_obj in network:
                        return True
                    # Treat IPv6 ::1 and IPv4 127.0.0.1 equivalently when rule is explicit loopback CIDR
                    if is_loopback and network.network_address.is_loopback:
                        return True
                else:
                    rule_ip = AuthManager.normalize_ip(rule)
                    if rule_ip is not None:
                        if ip_obj == rule_ip:
                            return True
                        if is_loopback and rule_ip.is_loopback:
                            return True
            except ValueError:
                continue

        return False

    # --- SSH Public Key Validation ---
    @staticmethod
    def parse_and_validate_public_key(key_text: str) -> Tuple[asyncssh.SSHKey, str]:
        """
        Parses an OpenSSH public key and returns (SSHKey object, SHA-256 fingerprint).
        Raises ValueError if invalid.
        """
        clean_text = key_text.strip()
        if not clean_text:
            raise ValueError("SSH public key cannot be empty.")
        try:
            key_obj = asyncssh.import_public_key(clean_text)
            fingerprint = key_obj.get_fingerprint()
            return key_obj, fingerprint
        except Exception as e:
            raise ValueError(f"Invalid OpenSSH public key format: {str(e)}")

    @staticmethod
    def matches_registered_public_keys(incoming_key: asyncssh.SSHKey, registered_key_strings: List[str]) -> bool:
        """Compares an incoming public key against a tenant's registered public keys."""
        for reg_str in registered_key_strings:
            try:
                reg_key = asyncssh.import_public_key(reg_str.strip())
                if incoming_key == reg_key:
                    return True
            except Exception:
                continue
        return False
