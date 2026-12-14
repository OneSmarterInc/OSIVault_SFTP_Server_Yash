"""
OSI Secure SFTP Vault — Paid SaaS Plan Tiers & Subscription Policy Engine
Single source of truth for commercial multi-tenant plan presets, quotas,
concurrency caps, and subscription expiry checks.
"""

import datetime
from typing import Dict, Any, List, Optional

SAAS_PLANS: Dict[str, Dict[str, Any]] = {
    "starter": {
        "id": "starter",
        "label": "Starter",
        "default_quota_gb": 5.0,
        "max_connections": 5,
        "features": "TOTP 2FA, SSH Keys, Web Explorer, Chroot Jail",
    },
    "business": {
        "id": "business",
        "label": "Business",
        "default_quota_gb": 50.0,
        "max_connections": 25,
        "features": "Priority Concurrency, Webhooks, IP CIDR Rules, Audit CSV",
    },
    "enterprise": {
        "id": "enterprise",
        "label": "Enterprise",
        "default_quota_gb": 500.0,
        "max_connections": 0,  # Unlimited concurrent channels
        "features": "Unlimited Channels, Custom Quotas, Signed Audit Ledger",
    },
    "custom": {
        "id": "custom",
        "label": "Custom",
        "default_quota_gb": 25.0,
        "max_connections": 0,
        "features": "Tailored Organizational Allocation",
    },
}


def normalize_plan_tier(plan_tier: Optional[str]) -> str:
    """Normalizes a plan tier identifier, defaulting unknown tiers to 'starter'."""
    key = (plan_tier or "starter").strip().lower()
    return key if key in SAAS_PLANS else "starter"


def get_plan_spec(plan_tier: Optional[str]) -> Dict[str, Any]:
    """Returns plan specification metadata for a given tier."""
    return SAAS_PLANS[normalize_plan_tier(plan_tier)].copy()


def list_plans() -> List[Dict[str, Any]]:
    """Returns ordered list of available commercial SaaS plan tiers."""
    return [SAAS_PLANS[k].copy() for k in ("starter", "business", "enterprise", "custom")]


def is_plan_expired(plan_expires_at: Optional[str]) -> bool:
    """
    Returns True only when a non-empty subscription expiry timestamp is in the past (UTC).
    Empty or null values represent non-expiring subscriptions.
    """
    raw = (plan_expires_at or "").strip()
    if not raw:
        return False
    try:
        # Support YYYY-MM-DD date strings (valid through end of that UTC day) or full ISO datetimes
        if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
            exp_dt = datetime.datetime.fromisoformat(raw + "T23:59:59+00:00")
        else:
            exp_dt = datetime.datetime.fromisoformat(raw)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
        return datetime.datetime.now(datetime.timezone.utc) > exp_dt
    except ValueError:
        return False
