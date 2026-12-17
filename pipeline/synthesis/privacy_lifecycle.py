"""Privacy Lifecycle Assurance Engine for PsychoPassport Engine (proff).

Implements end-to-end data lifecycle, retention policy evaluation, deletion assurance,
and backup exposure boundary verification across sensitive data classes per TZ-0073.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import pathlib
import re
from typing import Any, Dict, List, Optional, Set, Tuple


class PrivacyLifecycleError(Exception):
    """Base exception for privacy lifecycle and retention violations."""

    def __init__(self, message: str, code: str = "PRIVACY_LIFECYCLE_ERROR"):
        super().__init__(message)
        self.message = message
        self.code = code


class DataRetentionError(PrivacyLifecycleError):
    """Raised when retention policy is missing, violated, or unapproved."""


class DeletionAssuranceError(PrivacyLifecycleError):
    """Raised when deletion safety or assurance contract is breached."""


class BackupExposureError(PrivacyLifecycleError):
    """Raised when backup boundary checks fail or unauthorized claims are made."""


class PrivacyLifecycleManager:
    """Manages sensitive data lifecycle, retention evaluation, safe deletion, and exposure boundaries."""

    CANONICAL_DATA_CLASSES = {
        "original_source",
        "normalized_messages",
        "evidence_index",
        "derived_observations",
        "report_draft",
        "review_packet",
        "session_artifacts",
        "audit_events",
        "ingestion_caches",
        "temporary_files",
        "error_logs",
        "backup_snapshot_copies",
    }

    # Data classes with formally approved automated TTLs
    ENFORCED_TTL_CLASSES = {
        "session_artifacts": 1800,  # 30 minutes
        "temporary_files": 3600,   # Ephemeral test duration
    }

    # Data classes requiring explicit Project Owner retention policies
    OWNER_POLICY_REQUIRED_CLASSES = {
        "original_source",
        "normalized_messages",
        "evidence_index",
        "derived_observations",
        "report_draft",
        "ingestion_caches",
    }

    # Statutory hold / immutable compliance classes
    STATUTORY_HOLD_CLASSES = {
        "audit_events",
    }

    def __init__(
        self,
        project_root: pathlib.Path,
        audit_logger: Optional[Any] = None,
    ):
        self.project_root = pathlib.Path(project_root).resolve()
        self.audit_logger = audit_logger

    # -------------------------------------------------------------------------
    # 1. Retention Policy Evaluation (FR-73-04, BLK-07)
    # -------------------------------------------------------------------------

    def evaluate_retention(
        self,
        data_class: str,
        created_at: datetime.datetime,
        current_time: Optional[datetime.datetime] = None,
        custom_ttl_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Evaluate retention status of an artifact based on canonical retention controls."""
        if data_class not in self.CANONICAL_DATA_CLASSES:
            raise DataRetentionError(f"Unknown data class '{data_class}'", code="UNKNOWN_DATA_CLASS")

        now = current_time or datetime.datetime.now(datetime.timezone.utc)
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=datetime.timezone.utc)

        age_seconds = (now - created_at).total_seconds()

        # E73-07: Data class has no approved retention policy
        if data_class in self.OWNER_POLICY_REQUIRED_CLASSES and custom_ttl_seconds is None:
            return {
                "data_class": data_class,
                "retention_status": "OWNER_DECISION_REQUIRED",
                "retention_rule": "REQUIRE_OWNER_POLICY",
                "expired": False,
                "age_seconds": max(0.0, age_seconds),
                "ttl_seconds": None,
                "report_retention_independent": True if data_class == "report_draft" else False,
                "action": "HOLD_PENDING_OWNER_POLICY",
            }

        # Statutory compliance holds (e.g. audit logs)
        if data_class in self.STATUTORY_HOLD_CLASSES:
            return {
                "data_class": data_class,
                "retention_status": "STATUTORY_COMPLIANCE_HOLD",
                "retention_rule": "PRESERVE_MIN_1_YEAR",
                "expired": False,
                "age_seconds": max(0.0, age_seconds),
                "ttl_seconds": 31536000,
                "action": "IMMUTABLE_PRESERVATION",
            }

        # Enforced TTL
        ttl = custom_ttl_seconds or self.ENFORCED_TTL_CLASSES.get(data_class, 1800)
        is_expired = age_seconds >= ttl

        # E73-06: Session expires but report persists independently
        report_independent = (data_class == "report_draft")

        return {
            "data_class": data_class,
            "retention_status": "EXPIRED" if is_expired else "ACTIVE",
            "retention_rule": f"TTL_{ttl}S",
            "expired": is_expired,
            "age_seconds": max(0.0, age_seconds),
            "ttl_seconds": ttl,
            "report_retention_independent": report_independent,
            "action": "PURGE_SCHEDULED" if is_expired else "RETAIN",
        }

    # -------------------------------------------------------------------------
    # 2. Safe Deletion & Assurance (FR-73-05, BLK-08)
    # -------------------------------------------------------------------------

    def safe_delete_artifact(
        self,
        target_path: pathlib.Path,
        caller_principal: str,
        allowed_staging_prefix: Optional[pathlib.Path] = None,
        simulate_failure: bool = False,
    ) -> Dict[str, Any]:
        """Safely delete an owned artifact with boundary, ownership, and failure verification."""
        target_resolved = pathlib.Path(target_path).resolve()
        staging_boundary = pathlib.Path(
            allowed_staging_prefix or (self.project_root / "outputs" / "staging")
        ).resolve()

        # E73-17 / E73-09 / E73-23: Boundary and ownership checks
        # Must be strictly within staging boundary
        try:
            target_resolved.relative_to(staging_boundary)
        except ValueError:
            # Target is outside allowed staging prefix
            raise DeletionAssuranceError(
                f"Deletion rejected: path '{target_path}' is outside staging boundary '{staging_boundary}'",
                code="PRESERVE_FOREIGN_FILE",
            )

        # Protect the staging root itself from recursive deletion
        if target_resolved == staging_boundary or target_resolved == self.project_root:
            raise DeletionAssuranceError(
                "Deletion rejected: cannot delete root staging directory",
                code="REJECT_RECURSIVE_ROOT_DELETE",
            )

        # Check for unowned or protected user files (e.g. PROF-TZ-*.md or governance)
        name_lower = target_resolved.name.lower()
        if name_lower.startswith("prof-tz"):
            raise DeletionAssuranceError(
                f"Deletion rejected: preserving user-owned specification file '{target_resolved.name}'",
                code="PRESERVE_USER_FILE",
            )

        # E73-08: Simulate cleanup failure
        if simulate_failure:
            if self.audit_logger:
                self.audit_logger.log_event(
                    action="artifact.deletion_failed",
                    principal_id=caller_principal,
                    scope="SYNTHETIC",
                    result="FAILURE",
                    error_code="FAIL_CLOSED_CLEANUP_ERROR",
                    metadata={"target": str(target_resolved)},
                )
            return {
                "target_path": str(target_resolved),
                "deleted": False,
                "status": "FAIL_CLOSED_OR_REPORTED_FAILURE",
                "error": "Simulated I/O failure during file deletion",
                "logical_delete": False,
                "cryptographic_erasure": False,
                "physical_erasure": False,
            }

        # Perform logical deletion
        if target_resolved.is_file():
            target_resolved.unlink()
        elif target_resolved.is_dir():
            # Only remove directory if empty or child files are owned
            target_resolved.rmdir()

        # Audit emission
        if self.audit_logger:
            self.audit_logger.log_event(
                action="artifact.deleted",
                principal_id=caller_principal,
                scope="SYNTHETIC",
                result="SUCCESS",
                metadata={"target": str(target_resolved)},
            )

        return {
            "target_path": str(target_resolved),
            "deleted": True,
            "status": "SUCCESS_LOGICAL_DELETE",
            "logical_delete": True,
            "cryptographic_erasure": False,  # Plaintext file unlinked; not crypto-shredded
            "physical_erasure": False,       # Standard NTFS unlink; not SSD wiped
        }

    def classify_deletion_capability(
        self,
        data_class: str,
        is_encrypted: bool,
        key_destroyed: bool,
        has_duplicate_copy: bool = False,
        is_ssd_ntfs: bool = True,
    ) -> Dict[str, Any]:
        """Classify the 6-tier deletion capability and verify epistemic bounds."""
        # E73-11: Session revoked but plaintext report remains
        if not is_encrypted:
            crypto_status = "NOT_CRYPTO_ERASURE"
            crypto_verified = False
        elif has_duplicate_copy:
            # E73-12: DPAPI secret deleted but duplicate copy exists
            crypto_status = "NOT_VERIFIED_DELETION"
            crypto_verified = False
        elif key_destroyed and is_encrypted:
            crypto_status = "CRYPTOGRAPHIC_ERASURE_VERIFIED"
            crypto_verified = True
        else:
            crypto_status = "UNVERIFIED"
            crypto_verified = False

        # E73-14: Unsupported physical erase claim
        physical_status = "REJECT_CLAIM" if is_ssd_ntfs else "UNSUPPORTED"

        return {
            "data_class": data_class,
            "LOGICAL_DELETE": "VERIFIED_IMPLEMENTED",
            "SESSION_REVOCATION": "VERIFIED_IMPLEMENTED",
            "KEY_REVOCATION": "VERIFIED_IMPLEMENTED" if key_destroyed else "NOT_REVOKED",
            "CRYPTOGRAPHIC_ERASURE": crypto_status,
            "PHYSICAL_ERASURE": physical_status,
            "BACKUP_COPY_DELETION": "UNVERIFIED_HOST_DEPENDENT",
            "crypto_erasure_verified": crypto_verified,
            "physical_erasure_claim_valid": False,
        }

    # -------------------------------------------------------------------------
    # 3. Residual & Duplicate Tracking (FR-73-07)
    # -------------------------------------------------------------------------

    def scan_residual_artifacts(
        self,
        staging_dir: pathlib.Path,
        active_manifest: List[pathlib.Path],
    ) -> Dict[str, Any]:
        """Detect residual and duplicate artifacts in staging directory."""
        staging_resolved = pathlib.Path(staging_dir).resolve()
        active_set = {pathlib.Path(p).resolve() for p in active_manifest}

        existing_files = [p for p in staging_resolved.rglob("*") if p.is_file()]
        residuals = [p for p in existing_files if p not in active_set]

        # E73-10: Duplicate tracking
        content_hashes: Dict[str, List[str]] = {}
        duplicates: List[Dict[str, Any]] = []

        for p in existing_files:
            try:
                h = hashlib.sha256(p.read_bytes()).hexdigest()
                if h in content_hashes:
                    content_hashes[h].append(str(p))
                    duplicates.append({
                        "hash": h,
                        "original": content_hashes[h][0],
                        "duplicate": str(p),
                        "status": "TRACK_DUPLICATE",
                    })
                else:
                    content_hashes[h] = [str(p)]
            except Exception:
                pass

        return {
            "staging_dir": str(staging_resolved),
            "total_files": len(existing_files),
            "active_manifest_count": len(active_set),
            "residual_count": len(residuals),
            "residual_artifacts": [str(p) for p in residuals],
            "duplicate_count": len(duplicates),
            "duplicates": duplicates,
            "status": "DETECT_RESIDUAL" if residuals else ("TRACK_DUPLICATE" if duplicates else "CLEAN"),
        }

    # -------------------------------------------------------------------------
    # 4. Backup Exposure Boundary (FR-73-06, BLK-09)
    # -------------------------------------------------------------------------

    def evaluate_backup_boundary(
        self,
        is_git_ignored: bool,
        is_host_backup_scanned: bool = False,
        owner_attestation: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Evaluate repository vs host-level backup exclusions."""
        # Repository level
        repo_status = "VERIFIED_EXCLUDED" if is_git_ignored else "NOT_EXCLUDED"

        # E73-22: Agent-generated owner backup attestation must be rejected
        if owner_attestation:
            signatory_role = owner_attestation.get("signatory_role")
            if signatory_role in ("SYSTEM_AGENT", "ASSISTANT", "AGENT"):
                raise BackupExposureError(
                    "Agent-generated owner backup attestation rejected (E73-22)",
                    code="REJECT_AGENT_ATTESTATION",
                )

        # E73-15 / E73-16: Host-level backup exclusion
        if not owner_attestation:
            host_status = "BACKUP_EXCLUSION_UNVERIFIED"
            owner_action_required = True
        else:
            host_status = "VERIFIED_BY_OWNER"
            owner_action_required = False

        return {
            "repository_level": repo_status,
            "host_level": host_status,
            "owner_verification_required": owner_action_required,
            "status": "BACKUP_EXCLUSION_UNVERIFIED" if owner_action_required else "VERIFIED",
        }

    # -------------------------------------------------------------------------
    # 5. Canonical Blocker Evidence Accounting (FR-73-10)
    # -------------------------------------------------------------------------

    def reconcile_blockers(
        self,
        evidence_records: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Reconcile canonical blocker statuses enforcing zero unjustified closures."""
        evaluated_statuses: Dict[str, str] = {}
        unjustified_closures = 0

        for blocker_id, data in evidence_records.items():
            reported = data.get("reported_status")
            evidence_complete = data.get("evidence_complete", False)
            external_controls_verified = data.get("external_controls_verified", False)
            owner_policy_required = data.get("owner_policy_required", False)

            # E73-19: Blocker CLOSED with incomplete evidence must be rejected
            if reported == "CLOSED" and not evidence_complete:
                unjustified_closures += 1
                # Forward-only correction
                if data.get("technical_controls_verified", False) or external_controls_verified:
                    final_status = "PARTIALLY_REMEDIATED"
                elif not owner_policy_required:
                    final_status = "PARTIALLY_REMEDIATED"
                else:
                    final_status = "PARTIALLY_REMEDIATED" if data.get("allow_partial", True) else "OPEN"
            elif reported == "PARTIALLY_REMEDIATED" and data.get("count_as_closed", False):
                # E73-20: Blocker PARTIAL counted as CLOSED must be rejected
                raise PrivacyLifecycleError(
                    f"Accounting error: Blocker {blocker_id} (PARTIAL) counted as CLOSED (E73-20)",
                    code="REJECT_ACCOUNTING",
                )
            else:
                final_status = reported or "OPEN"

            evaluated_statuses[blocker_id] = final_status

        total = len(evaluated_statuses)
        open_count = sum(1 for s in evaluated_statuses.values() if s == "OPEN")
        partial_count = sum(1 for s in evaluated_statuses.values() if "PARTIAL" in s)
        closed_count = sum(1 for s in evaluated_statuses.values() if s == "CLOSED")

        return {
            "total_blockers": total,
            "open_blockers": open_count,
            "partial_blockers": partial_count,
            "closed_blockers": closed_count,
            "unjustified_closures_detected": unjustified_closures,
            "blocker_statuses": evaluated_statuses,
            "accounting_status": "REJECT_CLOSURE" if unjustified_closures > 0 else "VALID_ACCOUNTING",
        }

    # -------------------------------------------------------------------------
    # 6. Real-Data Admission Gate (FR-73-11, BLK-01..02)
    # -------------------------------------------------------------------------

    def validate_real_data_admission(
        self,
        candidate_path: pathlib.Path,
        lawful_basis_verified: bool = False,
        consent_verified: bool = False,
        sample_manifest_verified: bool = False,
    ) -> Dict[str, Any]:
        """Evaluate real-data admission gate; fails closed to DENIED (E73-21)."""
        target = pathlib.Path(candidate_path)

        # E73-21: Real source read attempted without admission
        if not (lawful_basis_verified and consent_verified and sample_manifest_verified):
            return {
                "target_candidate": str(target),
                "admission_verdict": "DENIED",
                "real_content_access": "DENIED",
                "real_source_files_opened": 0,
                "real_messages_processed": 0,
                "blocking_reasons": [
                    "BLK-01: Lawful basis unverified",
                    "BLK-02: Participant consent unverified",
                ],
            }

        return {
            "target_candidate": str(target),
            "admission_verdict": "ADMITTED",
            "real_content_access": "PERMITTED",
        }

    # -------------------------------------------------------------------------
    # 7. Phase 7 Exit Gate Evaluation (FR-73-11, CRIT-18/19)
    # -------------------------------------------------------------------------

    def evaluate_ph07_exit(
        self,
        crit18_status: str,
        crit19_status: str,
    ) -> Dict[str, Any]:
        """Evaluate Phase 7 exit gate; fails closed if CRIT-18/19 are open (E73-24)."""
        crit18_ready = (crit18_status == "APPROVED")
        crit19_ready = (crit19_status == "SATISFIED")

        # E73-24: PH-07 exit attempted without CRIT-18/19
        if not (crit18_ready and crit19_ready):
            return {
                "exit_authorization": "NOT_AUTHORIZED",
                "ph07_status": "IN_PROGRESS",
                "ph08_status": "NOT_STARTED",
                "crit18_status": crit18_status,
                "crit19_status": crit19_status,
                "reason": "CRIT-18 (Human Review) and/or CRIT-19 (Consented Pilot) remain unfulfilled",
                "verdict": "REJECT",
            }

        return {
            "exit_authorization": "AUTHORIZED",
            "ph07_status": "COMPLETED",
            "ph08_status": "IN_PROGRESS",
        }

    # -------------------------------------------------------------------------
    # 8. Encrypted Case Storage Lifecycle Guard (TZ-0074, FR-74-10)
    # -------------------------------------------------------------------------

    def validate_case_storage_admission(
        self,
        case_id: str,
        principal_id: str,
        is_live_mode: bool = False,
        retention_policy_approved: bool = False,
    ) -> Dict[str, Any]:
        """Validate case admission into encrypted storage (E74-11, E74-16, E74-32)."""
        if is_live_mode:
            return {
                "case_id": case_id,
                "admission_verdict": "DENIED",
                "reason": "Live storage activation is strictly forbidden (INV-74-02, INV-74-20, E74-11)",
                "live_storage_activation": "FORBIDDEN",
            }

        return {
            "case_id": case_id,
            "admission_verdict": "PERMITTED_SYNTHETIC",
            "storage_mode": "ENCRYPTED_AEAD",
            "principal_id": principal_id,
            "retention_policy_approved": retention_policy_approved,
        }

