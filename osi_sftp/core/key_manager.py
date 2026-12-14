"""
OSI Secure SFTP Vault — SSH Host Key Manager
Automatically generates and manages host RSA / Ed25519 cryptographic keys.
"""

import os
import asyncssh

class SSHKeyManager:
    def __init__(self, key_path: str = None):
        if not key_path:
            key_path = os.path.join(
                os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
                "storage", "keys", "ssh_host_key"
            )
        self.key_path = os.path.abspath(key_path)

    def get_or_create_host_key(self) -> asyncssh.SSHKey:
        """Loads existing SSH host key or generates a new modern Ed25519 host key."""
        os.makedirs(os.path.dirname(self.key_path), exist_ok=True)
        if os.path.exists(self.key_path):
            try:
                return asyncssh.read_private_key(self.key_path)
            except Exception:
                pass

        # Generate new robust Ed25519 host key (modern, ultra-secure, instant startup)
        key = asyncssh.generate_private_key("ssh-ed25519")
        key.write_private_key(self.key_path)
        return key
