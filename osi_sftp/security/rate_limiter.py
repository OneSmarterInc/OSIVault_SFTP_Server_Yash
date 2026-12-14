"""
OSI Secure SFTP Vault — Enterprise NAT-Safe Brute-Force Defense & Rate Limiter
Prevents automated credential stuffing and dictionary attacks with:
  1. Thread-safe locking for concurrent asyncio + thread-pool workers
  2. Bounded memory eviction (prevents OOM under distributed multi-IP botnet floods)
  3. Account-scoped NAT-safe keys so one mistyped user behind an enterprise office NAT IP
     does not lock out the other 2,000+ employees in that organization
"""

import time
import threading
from typing import Dict, List, Tuple
from collections import OrderedDict


class RateLimiter:
    def __init__(
        self,
        max_failures: int = 5,
        window_seconds: int = 120,
        lockout_seconds: int = 300,
        max_entries: int = 50000,
    ):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self.max_entries = max(100, int(max_entries))
        self.failed_attempts: "OrderedDict[str, List[float]]" = OrderedDict()
        self.locked_ips: "OrderedDict[str, float]" = OrderedDict()
        self._lock = threading.Lock()
        self._ops_since_gc = 0

    @staticmethod
    def make_account_key(ip: str, identifier: str = "") -> str:
        ident = (identifier or "").strip().lower()
        return f"{ip}|{ident}" if ident else ip

    def _gc_unlocked(self, now: float):
        cutoff = now - self.window_seconds
        expired_locks = [k for k, until in self.locked_ips.items() if now >= until]
        for k in expired_locks:
            del self.locked_ips[k]

        stale_attempts = []
        for k, times in self.failed_attempts.items():
            fresh = [t for t in times if t > cutoff]
            if fresh:
                self.failed_attempts[k] = fresh
            else:
                stale_attempts.append(k)
        for k in stale_attempts:
            del self.failed_attempts[k]

        while len(self.failed_attempts) > self.max_entries:
            self.failed_attempts.popitem(last=False)
        while len(self.locked_ips) > self.max_entries:
            self.locked_ips.popitem(last=False)

    def is_locked(self, key: str) -> Tuple[bool, int]:
        """Returns (is_locked, remaining_lockout_seconds)."""
        now = time.time()
        with self._lock:
            if key in self.locked_ips:
                locked_until = self.locked_ips[key]
                if now < locked_until:
                    return True, int(locked_until - now)
                del self.locked_ips[key]
                self.failed_attempts.pop(key, None)
            return False, 0

    def record_failure(self, key: str) -> bool:
        """Records a failed attempt. Returns True if this failure triggered a lockout."""
        now = time.time()
        cutoff = now - self.window_seconds
        with self._lock:
            self._ops_since_gc += 1
            if self._ops_since_gc >= 512 or len(self.failed_attempts) >= self.max_entries:
                self._ops_since_gc = 0
                self._gc_unlocked(now)

            prev = self.failed_attempts.get(key, [])
            fresh = [t for t in prev if t > cutoff]
            fresh.append(now)
            self.failed_attempts[key] = fresh
            self.failed_attempts.move_to_end(key)

            if len(fresh) >= self.max_failures:
                self.locked_ips[key] = now + self.lockout_seconds
                self.locked_ips.move_to_end(key)
                return True
            return False

    def record_success(self, key: str):
        """Clears failed attempts upon legitimate successful authentication."""
        with self._lock:
            self.failed_attempts.pop(key, None)
            self.locked_ips.pop(key, None)
