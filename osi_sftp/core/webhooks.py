"""
OSI Secure SFTP Vault — Webhook Dispatcher Engine
Dispatches signed asynchronous HTTP webhooks to external company APIs
on file transfer lifecycle events (UPLOAD, DOWNLOAD, DELETE).
"""

import os
import hmac
import json
import hashlib
import socket
import asyncio
import datetime
import logging
import ipaddress
import urllib.parse
from typing import Dict, Any, Optional
import urllib.request
import urllib.error

logger = logging.getLogger("osi_sftp.webhooks")

class WebhookDispatcher:
    @staticmethod
    def _is_safe_webhook_url(url: str) -> bool:
        """Blocks cloud metadata / link-local SSRF targets unless explicitly allowed."""
        try:
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                return False
            if os.environ.get("OSI_ALLOW_PRIVATE_WEBHOOKS") == "1":
                return True
            host = parsed.hostname.strip().lower()
            try:
                ip = ipaddress.ip_address(host)
                return not (ip.is_link_local or ip.is_multicast or ip.is_unspecified)
            except ValueError:
                pass
            # Resolve host if reachable locally; ignore NXDOMAIN (e.g. offline/example domains)
            try:
                infos = socket.getaddrinfo(host, None)
                for _, _, _, _, sockaddr in infos:
                    ip = ipaddress.ip_address(sockaddr[0])
                    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
                        return False
            except socket.gaierror:
                pass
            return True
        except Exception:
            return False

    @staticmethod
    def _send_sync(url: str, payload_bytes: bytes, signature: str):
        try:
            req = urllib.request.Request(
                url,
                data=payload_bytes,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "OSI-Vault-Webhook-Agent/2.0",
                    "X-OSI-Signature": f"sha256={signature}"
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                pass
        except Exception as exc:
            # Webhook delivery errors are logged without interrupting the SFTP transfer
            logger.warning("Webhook delivery to %s failed: %s", url, exc)

    @classmethod
    async def dispatch(
        cls,
        webhook_url: Optional[str],
        event_name: str,
        tenant_info: Dict[str, Any],
        file_info: Dict[str, Any],
        client_ip: str,
        secret_key: Optional[str] = None
    ):
        """Asynchronously dispatches webhook event in background task."""
        if not webhook_url or not cls._is_safe_webhook_url(webhook_url):
            return

        effective_secret = secret_key or os.environ.get("OSI_WEBHOOK_SECRET", "osi_vault_secret")

        payload = {
            "event": event_name,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "tenant": {
                "id": tenant_info.get("id"),
                "email": tenant_info.get("email"),
                "username": tenant_info.get("username")
            },
            "file": file_info,
            "client_ip": client_ip
        }

        payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        signature = hmac.new(effective_secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()

        # Run non-blocking in executor so SFTP is never blocked
        loop = asyncio.get_running_loop()
        loop.run_in_executor(None, cls._send_sync, webhook_url, payload_bytes, signature)
