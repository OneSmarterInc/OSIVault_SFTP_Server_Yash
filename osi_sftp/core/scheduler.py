"""
OSI Secure SFTP Vault — Enterprise Scheduled Transfer & Rate-Controlled Job Engine
Provides Files.com-grade recurring cron / interval / one-shot dispatch jobs capable of
delivering batches to 2,000+ clients with bounded RAM, bounded concurrency, quota checks,
and batched metadata writes without blocking the live SFTP event loop.
"""

import os
import io
import json
import asyncio
import datetime
import tempfile
import posixpath
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional, List, Dict, Any, Tuple

from ..database.org_store import normalize_folder_path
from ..security.vfs import VFSJail
from .automations import AutomationEngine
from .plans import is_plan_expired

logger = logging.getLogger("osi_sftp.scheduler")


class CronSchedule:
    """Zero-dependency UTC cron, interval, and one-shot schedule evaluator."""

    MACROS = {
        "@hourly": "0 * * * *",
        "@daily": "0 0 * * *",
        "@midnight": "0 0 * * *",
        "@weekly": "0 0 * * 0",
        "@monthly": "0 0 1 * *",
    }

    @staticmethod
    def _parse_utc_str(ts: str) -> datetime.datetime:
        clean = (ts or "").strip()
        if clean.endswith("Z"):
            clean = clean[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        else:
            dt = dt.astimezone(datetime.timezone.utc)
        return dt

    @staticmethod
    def _parse_field(field: str, min_val: int, max_val: int, is_dow: bool = False) -> Tuple[bool, set]:
        raw = field.strip()
        if raw == "*":
            return True, set(range(min_val, max_val + 1))

        vals = set()
        for part in raw.split(","):
            part = part.strip()
            if not part:
                raise ValueError(f"Empty cron segment in '{field}'")
            step = 1
            if "/" in part:
                base, step_s = part.split("/", 1)
                step = int(step_s)
                if step <= 0:
                    raise ValueError(f"Invalid cron step '{step_s}'")
            else:
                base = part

            if base == "*":
                start, end = min_val, max_val
            elif "-" in base:
                a_s, b_s = base.split("-", 1)
                start, end = int(a_s), int(b_s)
                if start > end:
                    raise ValueError(f"Invalid cron range '{base}'")
            else:
                start = end = int(base)

            for v in range(start, end + 1, step):
                norm_v = 0 if (is_dow and v == 7) else v
                if norm_v < min_val or norm_v > max_val:
                    raise ValueError(f"Cron value {v} out of bounds [{min_val}..{max_val}]")
                vals.add(norm_v)
        if not vals:
            raise ValueError(f"Empty cron set for '{field}'")
        return False, vals

    @classmethod
    def validate_and_normalize(cls, expr: str) -> str:
        raw = (expr or "").strip()
        if not raw:
            raise ValueError("Schedule expression cannot be empty.")

        low = raw.lower()
        if low in cls.MACROS:
            return low

        if low.startswith("interval:"):
            spec = low.split(":", 1)[1].strip()
            if spec.endswith("m"):
                mins = int(spec[:-1])
                if mins < 1:
                    raise ValueError("Interval minutes must be >= 1.")
                return f"interval:{mins}m"
            sec = int(spec[:-1] if spec.endswith("s") else spec)
            if sec < 10:
                raise ValueError("Interval seconds must be >= 10.")
            return f"interval:{sec}s"

        if low.startswith("once:"):
            dt = cls._parse_utc_str(raw.split(":", 1)[1])
            return f"once:{dt.strftime('%Y-%m-%d %H:%M:%S')}"

        parts = raw.split()
        if len(parts) != 5:
            raise ValueError("Cron expression must have 5 fields ('MIN HOUR DOM MON DOW'), macro (@hourly/@daily), interval:Ns, or once:ISO.")
        cls._parse_field(parts[0], 0, 59)
        cls._parse_field(parts[1], 0, 23)
        cls._parse_field(parts[2], 1, 31)
        cls._parse_field(parts[3], 1, 12)
        cls._parse_field(parts[4], 0, 6, is_dow=True)
        return " ".join(parts)

    @classmethod
    def compute_next_run(cls, expr: str, after_utc: Optional[Any] = None) -> str:
        norm = cls.validate_and_normalize(expr)
        if after_utc is None:
            base = datetime.datetime.now(datetime.timezone.utc)
        elif isinstance(after_utc, str):
            base = cls._parse_utc_str(after_utc)
        else:
            base = after_utc.astimezone(datetime.timezone.utc) if after_utc.tzinfo else after_utc.replace(tzinfo=datetime.timezone.utc)

        low = norm.lower()
        if low.startswith("once:"):
            return low.split(":", 1)[1].strip()

        if low.startswith("interval:"):
            spec = low.split(":", 1)[1]
            secs = int(spec[:-1]) * 60 if spec.endswith("m") else int(spec[:-1])
            return (base + datetime.timedelta(seconds=max(10, secs))).strftime("%Y-%m-%d %H:%M:%S")

        cron_str = cls.MACROS.get(low, norm)
        f_min, f_hr, f_dom, f_mon, f_dow = cron_str.split()
        _, mins = cls._parse_field(f_min, 0, 59)
        _, hrs = cls._parse_field(f_hr, 0, 23)
        dom_star, doms = cls._parse_field(f_dom, 1, 31)
        _, mons = cls._parse_field(f_mon, 1, 12)
        dow_star, dows = cls._parse_field(f_dow, 0, 6, is_dow=True)

        # Advance at least 1 minute past base boundary
        candidate = base.replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
        limit = candidate + datetime.timedelta(days=366)
        while candidate <= limit:
            if candidate.month not in mons:
                # Skip to 1st of next month
                if candidate.month == 12:
                    candidate = candidate.replace(year=candidate.year + 1, month=1, day=1, hour=0, minute=0)
                else:
                    candidate = candidate.replace(month=candidate.month + 1, day=1, hour=0, minute=0)
                continue

            cron_dow = (candidate.weekday() + 1) % 7  # Sun=0..Sat=6
            if dom_star and dow_star:
                day_ok = True
            elif dom_star:
                day_ok = cron_dow in dows
            elif dow_star:
                day_ok = candidate.day in doms
            else:
                day_ok = (candidate.day in doms) or (cron_dow in dows)

            if not day_ok:
                candidate = (candidate + datetime.timedelta(days=1)).replace(hour=0, minute=0)
                continue
            if candidate.hour not in hrs:
                candidate = (candidate + datetime.timedelta(hours=1)).replace(minute=0)
                continue
            if candidate.minute in mins:
                return candidate.strftime("%Y-%m-%d %H:%M:%S")
            candidate += datetime.timedelta(minutes=1)

        raise ValueError(f"Could not find next occurrence within 366 days for '{expr}'")


def _render_user_target_dir(template_folder: str, user: Dict[str, Any]) -> str:
    """Computes a safe recipient virtual directory for per-user fan-out without user collisions."""
    uname = os.path.basename((user.get("username") or "client").replace("\\", "/").replace("\x00", "")) or "client"
    if uname in (".", ".."):
        uname = "client"
    raw = (template_folder or "/dispatches/{username}").strip()
    if "{username}" in raw:
        rendered = raw.replace("{username}", uname)
    elif raw in ("{home_dir}", "/home"):
        home = normalize_folder_path(user.get("home_dir") or "/")
        rendered = posixpath.join(home, "inbox")
    else:
        rendered = posixpath.join(normalize_folder_path(raw), uname)
    return normalize_folder_path(rendered)


class ScheduledTransferManager:
    """Executes due scheduled transfers & persistent rate-controlled dispatch jobs."""

    _RAM_FANOUT_LIMIT = int(os.environ.get("OSI_FANOUT_RAM_BYTES", str(2 * 1024 * 1024)))

    def __init__(self, db, crypto, vault_root: str, poll_interval_seconds: float = 2.0):
        self.db = db
        self.crypto = crypto
        self.vault_root = vault_root
        self.poll_interval_seconds = max(0.5, float(poll_interval_seconds))
        self._stop_event: Optional[asyncio.Event] = None
        self._task: Optional[asyncio.Task] = None

    async def start(self):
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self.run_forever())

    async def stop(self):
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=5.0)
            except Exception:
                self._task.cancel()
            self._task = None

    async def run_forever(self):
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            try:
                await asyncio.to_thread(self.tick_sync)
            except Exception as exc:
                logger.warning("Scheduler tick error: %s", exc)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.poll_interval_seconds)
            except asyncio.TimeoutError:
                pass

    def enqueue_schedule_now(self, org_id: str, schedule_id: str) -> Optional[Dict[str, Any]]:
        sch = self.db.orgs.get_scheduled_transfer(org_id, schedule_id)
        if not sch:
            return None
        payload = {
            "schedule_name": sch["name"],
            "source_pattern": sch["source_pattern"],
            "action_type": sch["action_type"],
            "target_folder": sch["target_folder"],
            "target_org_id": sch.get("target_org_id") or "",
            "target_group_id": sch.get("target_group_id") or "",
            "allowed_extensions": sch.get("allowed_extensions") or "",
            "check_non_empty": bool(sch.get("check_non_empty", 1)),
            "max_concurrency": int(sch.get("max_concurrency") or 32),
        }
        return self.db.orgs.create_transfer_job(org_id, sch["id"], "MANUAL_TRIGGER", payload)

    def tick_sync(self, now_utc: Optional[datetime.datetime] = None) -> Dict[str, int]:
        """Synchronously claims due schedules & processes pending batch transfer jobs."""
        now_dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=datetime.timezone.utc)
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")

        claimed_sched_jobs = self.db.orgs.claim_due_scheduled_transfers(
            now_str,
            lambda expr, base_s: CronSchedule.compute_next_run(expr, after_utc=base_s),
        )
        pending_jobs = self.db.orgs.claim_pending_transfer_jobs(limit=10)
        processed = 0
        for job in pending_jobs:
            self.process_claimed_job_sync(job)
            processed += 1
        return {"due_enqueued": len(claimed_sched_jobs), "jobs_processed": processed}

    def process_claimed_job_sync(self, job: Dict[str, Any]) -> Dict[str, Any]:
        job_id = job["id"]
        org_id = job["org_id"]
        schedule_id = job.get("schedule_id") or ""
        payload = json.loads(job.get("payload_json") or "{}")
        org = self.db.orgs.get_organization_by_id(org_id)

        if not org or not org.get("is_active") or is_plan_expired(org.get("plan_expires_at")):
            self.db.orgs.finish_transfer_job(
                job_id, "FAILED", 0, 0, 0,
                "Organization inactive or subscription expired.", schedule_id=schedule_id,
            )
            return {"status": "FAILED", "completed": 0, "failed": 0}

        source_pattern = payload.get("source_pattern", "/*")
        action = payload.get("action_type", "COPY")
        target_folder = payload.get("target_folder", "/processed")
        target_org_id = payload.get("target_org_id") or ""
        target_group_id = payload.get("target_group_id") or ""
        allowed_ext_raw = (payload.get("allowed_extensions") or "").strip()
        check_non_empty = bool(payload.get("check_non_empty", True))
        max_conc = max(1, min(64, int(payload.get("max_concurrency") or 32)))

        # Validate destination organization if cross-org
        dst_org_id = org_id
        if action == "CROSS_ORG_TRANSFER":
            if not target_org_id or not self.db.orgs.is_partner_channel_approved(org_id, target_org_id):
                self.db.orgs.finish_transfer_job(
                    job_id, "FAILED", 0, 0, 0,
                    "Cross-org partner channel not approved.", schedule_id=schedule_id,
                )
                return {"status": "FAILED", "completed": 0, "failed": 0}
            dst_org = self.db.orgs.get_organization_by_id(target_org_id)
            if not dst_org or not dst_org.get("is_active") or is_plan_expired(dst_org.get("plan_expires_at")):
                self.db.orgs.finish_transfer_job(
                    job_id, "FAILED", 0, 0, 0,
                    "Target partner organization inactive or expired.", schedule_id=schedule_id,
                )
                return {"status": "FAILED", "completed": 0, "failed": 0}
            dst_org_id = target_org_id
        else:
            dst_org = org

        # Discover matching encrypted vault files in source Org
        src_vfs = VFSJail(self.vault_root, org_id, 0)
        files_meta = self.db.orgs.list_org_files_metadata(org_id)
        allowed_exts = {
            ("." + e.strip().lstrip(".").lower())
            for e in allowed_ext_raw.split(",")
            if e.strip()
        } if allowed_ext_raw else set()

        matched_sources: List[Tuple[str, str, int]] = []
        for vp, meta in sorted(files_meta.items()):
            if not AutomationEngine._matches_pattern(vp, source_pattern):
                continue
            fname = posixpath.basename(vp)
            if fname.startswith(".osi_vault_tmp_"):
                continue
            ext = os.path.splitext(fname)[1].lower()
            if allowed_exts and ext not in allowed_exts:
                continue
            sz = int(meta.get("file_size_bytes") or 0)
            if check_non_empty and sz <= 0:
                continue
            p_enc = src_vfs.resolve_physical_path(vp, is_encrypted_file=True)
            if os.path.isfile(p_enc):
                matched_sources.append((vp, p_enc, sz))

        if not matched_sources:
            self.db.orgs.finish_transfer_job(
                job_id, "COMPLETED", 0, 0, 0,
                "No matching source files found for scheduled window.", schedule_id=schedule_id,
            )
            return {"status": "COMPLETED", "completed": 0, "failed": 0}

        # Build recipient targets cleanly
        recipients: List[Dict[str, Any]] = []
        if action == "FANOUT_TO_USERS":
            recipients = self.db.orgs.list_active_org_users_for_fanout(org_id, include_admins=False)
            if not recipients:
                recipients = self.db.orgs.list_active_org_users_for_fanout(org_id, include_admins=True)
        elif action == "FANOUT_TO_GROUP":
            recipients = self.db.orgs.list_active_group_users_for_fanout(org_id, target_group_id)

        if action in ("FANOUT_TO_USERS", "FANOUT_TO_GROUP") and not recipients:
            self.db.orgs.finish_transfer_job(
                job_id, "COMPLETED", 0, 0, 0,
                "No active target recipients found.", schedule_id=schedule_id,
            )
            return {"status": "COMPLETED", "completed": 0, "failed": 0}

        # Pre-check aggregate quota on destination Org
        target_quota = int(dst_org.get("quota_bytes") or 0)
        if target_quota > 0:
            per_file_copies = len(recipients) if action in ("FANOUT_TO_USERS", "FANOUT_TO_GROUP") else 1
            projected_bytes = sum(sz * per_file_copies for _, _, sz in matched_sources)
            used_now = self.db.orgs.get_org_used_bytes(dst_org_id)
            # Only reject early if definitely exceeding quota; per-file overwrite edge cases still safe
            existing_map = self.db.orgs.list_org_files_metadata(dst_org_id) if (used_now + projected_bytes > target_quota) else {}
            if used_now + projected_bytes > target_quota:
                delta_needed = 0
                dst_vfs_q = VFSJail(self.vault_root, dst_org_id, target_quota)
                for src_vp, _, sz in matched_sources:
                    fname = posixpath.basename(src_vp)
                    if action in ("FANOUT_TO_USERS", "FANOUT_TO_GROUP"):
                        for rec in recipients:
                            dvp = dst_vfs_q.sanitize_virtual_path(posixpath.join(_render_user_target_dir(target_folder, rec), fname))
                            prev_sz = int((existing_map.get(dvp) or {}).get("file_size_bytes") or 0)
                            delta_needed += max(0, sz - prev_sz)
                    else:
                        dvp = dst_vfs_q.sanitize_virtual_path(posixpath.join(normalize_folder_path(target_folder), fname))
                        prev_sz = int((existing_map.get(dvp) or {}).get("file_size_bytes") or 0)
                        delta_needed += max(0, sz - prev_sz)
                if used_now + delta_needed > target_quota:
                    self.db.orgs.finish_transfer_job(
                        job_id, "FAILED", 0, 0, 0,
                        "Destination organization storage quota exceeded for scheduled batch.",
                        schedule_id=schedule_id,
                    )
                    self.db.log_event(
                        "SCHEDULED_QUOTA_EXCEEDED",
                        org_id,
                        "127.0.0.1",
                        f"Scheduled job '{payload.get('schedule_name', job_id)}' aborted: quota exceeded.",
                        org_id=org_id,
                    )
                    return {"status": "FAILED", "completed": 0, "failed": 0}

        dst_vfs = VFSJail(self.vault_root, dst_org_id, target_quota)
        total_items = 0
        completed_items = 0
        failed_items = 0
        last_err = ""

        # Execute each matched source file with 1 single decrypt -> parallel rate-controlled encrypts
        for src_vp, src_phys, plain_sz in matched_sources:
            fname = posixpath.basename(src_vp)
            target_vpaths: List[str] = []
            if action in ("FANOUT_TO_USERS", "FANOUT_TO_GROUP"):
                for rec in recipients:
                    tdir = _render_user_target_dir(target_folder, rec)
                    cand = dst_vfs.sanitize_virtual_path(posixpath.join(tdir, fname))
                    if cand != src_vp:
                        target_vpaths.append(cand)
            else:
                tdir = normalize_folder_path(target_folder)
                cand = dst_vfs.sanitize_virtual_path(posixpath.join(tdir, fname))
                if action in ("COPY", "MOVE") and cand == src_vp:
                    continue
                target_vpaths.append(cand)

            if not target_vpaths:
                continue
            total_items += len(target_vpaths)

            tmp_plain_path = None
            ram_bytes: Optional[bytes] = None
            try:
                # Decrypt source ONCE using source org key
                reader = self.crypto.open_decrypted_reader(src_phys, org_id)
                try:
                    if reader.total_size <= self._RAM_FANOUT_LIMIT:
                        buf = io.BytesIO()
                        while True:
                            chunk = reader.read(512 * 1024)
                            if not chunk:
                                break
                            buf.write(chunk)
                        ram_bytes = buf.getvalue()
                        actual_len = len(ram_bytes)
                    else:
                        fd, tmp_plain_path = tempfile.mkstemp(prefix="osi_sched_plain_")
                        actual_len = 0
                        with os.fdopen(fd, "wb") as tf:
                            while True:
                                chunk = reader.read(1024 * 1024)
                                if not chunk:
                                    break
                                tf.write(chunk)
                                actual_len += len(chunk)
                finally:
                    reader.close()

                # Pre-create distinct target parent folders once cleanly
                parent_dirs = {os.path.dirname(dst_vfs.resolve_physical_path(vp, True)) for vp in target_vpaths}
                for pd in parent_dirs:
                    os.makedirs(pd, exist_ok=True)

                def _encrypt_one(dst_vpath: str) -> Tuple[str, str, int, str]:
                    dst_phys = dst_vfs.resolve_physical_path(dst_vpath, is_encrypted_file=True)
                    if ram_bytes is not None:
                        stream = io.BytesIO(ram_bytes)
                        sz_out, sha_out = self.crypto.encrypt_file_stream(
                            stream, dst_phys, dst_org_id, total_bytes_hint=actual_len
                        )
                    else:
                        with open(tmp_plain_path, "rb") as sf:
                            sz_out, sha_out = self.crypto.encrypt_file_stream(
                                sf, dst_phys, dst_org_id, total_bytes_hint=actual_len
                            )
                    return (dst_org_id, dst_vpath, sz_out, sha_out)

                meta_batch: List[tuple] = []
                file_completed = 0
                file_failed = 0
                with ThreadPoolExecutor(max_workers=max_conc) as pool:
                    futures = [pool.submit(_encrypt_one, vp) for vp in target_vpaths]
                    for fut in as_completed(futures):
                        try:
                            meta_batch.append(fut.result())
                            file_completed += 1
                            if len(meta_batch) >= 250:
                                self.db.orgs.bulk_save_org_file_metadata(meta_batch)
                                meta_batch.clear()
                        except Exception as exc:
                            file_failed += 1
                            last_err = f"{type(exc).__name__}: {exc}"

                if meta_batch:
                    self.db.orgs.bulk_save_org_file_metadata(meta_batch)
                    meta_batch.clear()

                completed_items += file_completed
                failed_items += file_failed

                if action == "MOVE" and file_failed == 0 and file_completed == len(target_vpaths) and os.path.exists(src_phys):
                    os.remove(src_phys)
                    self.db.orgs.delete_org_file_metadata(org_id, src_vp)

            except Exception as exc:
                failed_items += len(target_vpaths)
                last_err = f"{type(exc).__name__}: {exc}"
            finally:
                if tmp_plain_path and os.path.exists(tmp_plain_path):
                    try:
                        os.remove(tmp_plain_path)
                    except Exception:
                        pass

        final_status = "COMPLETED" if failed_items == 0 else ("PARTIAL_FAILED" if completed_items > 0 else "FAILED")
        self.db.orgs.finish_transfer_job(
            job_id, final_status, total_items, completed_items, failed_items,
            last_err, schedule_id=schedule_id,
        )
        self.db.log_event(
            "SCHEDULED_TRANSFER_EXECUTED",
            org_id,
            "127.0.0.1",
            f"Job '{payload.get('schedule_name', job_id)}' [{action}] finished: {completed_items}/{total_items} delivered ({final_status})",
            org_id=org_id,
        )
        if action == "CROSS_ORG_TRANSFER" and completed_items > 0:
            self.db.log_event(
                "SCHEDULED_PARTNER_RECEIVE",
                dst_org_id,
                "127.0.0.1",
                f"Received {completed_items} scheduled file(s) from '{org['slug']}'",
                org_id=dst_org_id,
            )
        return {"status": final_status, "total": total_items, "completed": completed_items, "failed": failed_items}
