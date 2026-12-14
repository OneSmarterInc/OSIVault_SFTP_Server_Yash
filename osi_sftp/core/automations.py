"""
OSI Secure SFTP Vault — Built-in Automation & Partner Routing Engine
Implements Files.com-style event-driven automations:
  1. Pattern-matched triggers on FILE_UPLOADED (e.g. /daily_reports/*.csv)
  2. Built-in validation gates (non-empty check, allowed extensions, cryptographic decrypt verification)
  3. Intra-org COPY / MOVE and Platform-Approved CROSS_ORG_TRANSFER (decrypt + re-encrypt under target Org key)
  4. Full hash-chained audit logging for both source and target Organizations
"""

import os
import io
import fnmatch
import tempfile
import posixpath
from typing import Dict, Any, List
from ..database.org_store import normalize_folder_path
from ..security.vfs import VFSJail


class AutomationEngine:
    @staticmethod
    def _matches_pattern(org_vpath: str, pattern: str) -> bool:
        pat = normalize_folder_path(pattern or "/*")
        if pat in ("/*", "*"):
            return True
        if fnmatch.fnmatch(org_vpath, pat):
            return True
        # Also allow '/folder/*' to match nested files '/folder/sub/file.txt'
        if pat.endswith("/*"):
            prefix = pat[:-1]
            if org_vpath.startswith(prefix):
                return True
        return False

    @staticmethod
    def run_upload_automations_sync(
        db,
        crypto,
        vault_root: str,
        org_id: str,
        org_vpath: str,
        plaintext_size: int,
        sha256_hash: str,
        peer_ip: str = "127.0.0.1",
    ) -> List[Dict[str, Any]]:
        """
        Synchronously evaluates and executes matching upload automation rules for an Organization.
        Intended to run in a worker thread (asyncio.to_thread) so SFTP/Web loops stay responsive.
        """
        if not org_id or not hasattr(db, "orgs"):
            return []

        rules = db.orgs.list_automation_rules(org_id, active_only=True)
        if not rules:
            return []

        results: List[Dict[str, Any]] = []
        src_vfs = VFSJail(vault_root, org_id, 0)
        src_phys = src_vfs.resolve_physical_path(org_vpath, is_encrypted_file=True)
        if not os.path.isfile(src_phys):
            return []

        filename = posixpath.basename(org_vpath)
        ext = os.path.splitext(filename)[1].lower()

        for rule in rules:
            if rule.get("trigger_event") != "FILE_UPLOADED":
                continue
            if not AutomationEngine._matches_pattern(org_vpath, rule.get("source_pattern", "/*")):
                continue

            # 1. Validation Gate: non-empty
            if rule.get("check_non_empty", 1) and plaintext_size <= 0:
                db.log_event(
                    "AUTOMATION_VALIDATION_FAILED",
                    org_id,
                    peer_ip,
                    f"Rule '{rule['name']}' blocked empty file '{org_vpath}' (0 bytes).",
                    org_id=org_id,
                )
                results.append({"rule_id": rule["id"], "status": "blocked_empty"})
                continue

            # 2. Validation Gate: allowed extensions
            allowed_ext_raw = (rule.get("allowed_extensions") or "").strip()
            if allowed_ext_raw:
                allowed = {
                    ("." + e.strip().lstrip(".").lower())
                    for e in allowed_ext_raw.split(",")
                    if e.strip()
                }
                if allowed and ext not in allowed:
                    db.log_event(
                        "AUTOMATION_VALIDATION_FAILED",
                        org_id,
                        peer_ip,
                        f"Rule '{rule['name']}' rejected '{org_vpath}' (extension '{ext}' not in {sorted(allowed)}).",
                        org_id=org_id,
                    )
                    results.append({"rule_id": rule["id"], "status": "blocked_extension"})
                    continue

            action = rule.get("action_type", "COPY")
            target_folder = normalize_folder_path(rule.get("target_folder") or "/processed")
            target_vpath = posixpath.join(target_folder, filename)

            # Prevent infinite self-loop if target equals source
            if action in ("COPY", "MOVE") and target_vpath == org_vpath:
                continue

            try:
                if action in ("COPY", "MOVE"):
                    target_org_id = org_id
                    target_org = db.orgs.get_organization_by_id(org_id)
                elif action == "CROSS_ORG_TRANSFER":
                    target_org_id = rule.get("target_org_id") or ""
                    if not target_org_id or not db.orgs.is_partner_channel_approved(org_id, target_org_id):
                        db.log_event(
                            "AUTOMATION_BLOCKED",
                            org_id,
                            peer_ip,
                            f"Rule '{rule['name']}' denied: Partner Channel to '{target_org_id}' not approved.",
                            org_id=org_id,
                        )
                        results.append({"rule_id": rule["id"], "status": "channel_not_approved"})
                        continue
                    target_org = db.orgs.get_organization_by_id(target_org_id)
                    if not target_org or not target_org.get("is_active"):
                        results.append({"rule_id": rule["id"], "status": "target_org_inactive"})
                        continue
                else:
                    continue

                dst_vfs = VFSJail(
                    vault_root,
                    target_org_id,
                    int(target_org.get("quota_bytes") or 0),
                    usage_fn=lambda oid=target_org_id: db.orgs.get_org_used_bytes(oid),
                )
                if not dst_vfs.check_quota(plaintext_size, overwrite_vpath=target_vpath):
                    db.log_event(
                        "AUTOMATION_QUOTA_EXCEEDED",
                        org_id,
                        peer_ip,
                        f"Rule '{rule['name']}' failed: target org '{target_org['slug']}' quota exceeded.",
                        org_id=org_id,
                    )
                    results.append({"rule_id": rule["id"], "status": "quota_exceeded"})
                    continue

                dst_phys = dst_vfs.resolve_physical_path(target_vpath, is_encrypted_file=True)
                os.makedirs(os.path.dirname(dst_phys), exist_ok=True)

                # Stream decrypt with Source Org Key -> spool -> Re-encrypt with Target Org Key
                with tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024, mode="w+b") as spool:
                    reader = crypto.open_decrypted_reader(src_phys, org_id)
                    try:
                        while True:
                            chunk = reader.read(1024 * 1024)
                            if not chunk:
                                break
                            spool.write(chunk)
                    finally:
                        reader.close()

                    spool.seek(0, io.SEEK_END)
                    total_len = spool.tell()
                    spool.seek(0)
                    new_size, new_sha = crypto.encrypt_file_stream(
                        spool,
                        dst_phys,
                        target_org_id,
                        total_bytes_hint=total_len,
                    )

                db.orgs.save_org_file_metadata(target_org_id, target_vpath, new_size, new_sha)

                if action == "MOVE" and os.path.exists(src_phys):
                    os.remove(src_phys)
                    db.orgs.delete_org_file_metadata(org_id, org_vpath)

                db.orgs.record_automation_run(rule["id"])

                if action == "CROSS_ORG_TRANSFER":
                    src_org = db.orgs.get_organization_by_id(org_id)
                    src_slug = src_org["slug"] if src_org else org_id
                    db.log_event(
                        "AUTOMATED_CROSS_ORG_TRANSFER",
                        org_id,
                        peer_ip,
                        f"Rule '{rule['name']}': transferred '{org_vpath}' -> '{target_org['slug']}:{target_vpath}' (SHA-256: {new_sha})",
                        org_id=org_id,
                    )
                    db.log_event(
                        "AUTOMATED_PARTNER_RECEIVE",
                        target_org_id,
                        peer_ip,
                        f"Received '{target_vpath}' from partner '{src_slug}' via rule '{rule['name']}' (SHA-256: {new_sha})",
                        org_id=target_org_id,
                    )
                else:
                    db.log_event(
                        f"AUTOMATED_{action}",
                        org_id,
                        peer_ip,
                        f"Rule '{rule['name']}': {action} '{org_vpath}' -> '{target_vpath}' (SHA-256: {new_sha})",
                        org_id=org_id,
                    )

                results.append({
                    "rule_id": rule["id"],
                    "action": action,
                    "target_org_id": target_org_id,
                    "target_vpath": target_vpath,
                    "sha256": new_sha,
                    "status": "success",
                })
            except Exception as exc:
                db.log_event(
                    "AUTOMATION_ERROR",
                    org_id,
                    peer_ip,
                    f"Rule '{rule['name']}' failed on '{org_vpath}': {type(exc).__name__}",
                    org_id=org_id,
                )
                results.append({"rule_id": rule["id"], "status": "error", "error": str(exc)})

        return results
