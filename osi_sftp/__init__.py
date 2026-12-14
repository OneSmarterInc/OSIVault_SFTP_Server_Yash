"""
OSI Secure SFTP Vault — The Carrier-Grade, Zero-Trust SFTP Ecosystem
Author: OSI Vault Security System
License: MIT
"""

from .core.server import SFTPServer, VaultSSHServer
from .database.db_manager import DatabaseManager
from .security.crypto import VaultCryptoEngine
from .security.auth import AuthManager
from .security.vfs import VFSJail

__version__ = "2.0.0"

__all__ = [
    "SFTPServer",
    "VaultSSHServer",
    "DatabaseManager",
    "VaultCryptoEngine",
    "AuthManager",
    "VFSJail"
]
