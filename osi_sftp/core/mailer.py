"""
OSI Secure SFTP Vault — Optional Environment-Driven SMTP Invitation Mailer
Uses Python's built-in smtplib without external dependencies.
When OSI_SMTP_HOST is not set, safely returns sent=False so inline invite URLs keep working.
"""

import os
import ssl
import smtplib
import logging
from email.message import EmailMessage
from typing import Dict, Any

logger = logging.getLogger("osi_sftp.mailer")


class InviteMailer:
    """Sends onboarding invite links cleanly via SMTP when configured."""

    def __init__(
        self,
        host: str = "",
        port: int = 587,
        username: str = "",
        password: str = "",
        sender: str = "",
        use_tls: bool = True,
        timeout: float = 10.0,
    ):
        self.host = (host or "").strip()
        self.port = int(port or 587)
        self.username = (username or "").strip()
        self.password = password or ""
        self.sender = (sender or self.username or "noreply@osivault.local").strip()
        self.use_tls = bool(use_tls)
        self.timeout = float(timeout)

    @classmethod
    def from_env(cls) -> "InviteMailer":
        host = os.environ.get("OSI_SMTP_HOST", "")
        port = int(os.environ.get("OSI_SMTP_PORT", "587") or 587)
        username = os.environ.get("OSI_SMTP_USER", "")
        password = os.environ.get("OSI_SMTP_PASSWORD", "")
        sender = os.environ.get("OSI_SMTP_FROM", "")
        use_tls = os.environ.get("OSI_SMTP_USE_TLS", "1").strip().lower() not in ("0", "false", "no")
        return cls(
            host=host,
            port=port,
            username=username,
            password=password,
            sender=sender,
            use_tls=use_tls,
        )

    @property
    def configured(self) -> bool:
        return bool(self.host)

    def send_invitation_email(
        self,
        recipient_email: str,
        invite_url: str,
        organization_name: str = "OSI Secure SFTP Vault",
        role: str = "client",
    ) -> Dict[str, Any]:
        """Synchronously sends an onboarding invitation email; never raises on delivery error."""
        if not self.configured:
            return {"configured": False, "sent": False, "reason": "SMTP not configured"}

        org_label = (organization_name or "OSI Secure SFTP Vault").strip()
        msg = EmailMessage()
        msg["Subject"] = f"Invitation to join {org_label} (Secure SFTP Vault)"
        msg["From"] = self.sender
        msg["To"] = recipient_email
        msg.set_content(
            f"Hello,\n\n"
            f"You have been invited as a {role} to {org_label}.\n\n"
            f"Complete your zero-trust account & 2FA setup using this secure onboarding link:\n"
            f"{invite_url}\n\n"
            f"This invitation link is time-limited. If you did not expect this invitation, please ignore this email.\n"
        )

        try:
            with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as smtp:
                if self.use_tls:
                    smtp.starttls(context=ssl.create_default_context())
                if self.username and self.password:
                    smtp.login(self.username, self.password)
                smtp.send_message(msg)
            return {"configured": True, "sent": True, "reason": "sent"}
        except Exception as exc:
            logger.warning("SMTP invite delivery failed for '%s': %s", recipient_email, exc)
            return {"configured": True, "sent": False, "reason": f"{type(exc).__name__}: {exc}"}
