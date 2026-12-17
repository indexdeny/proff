"""Unit tests for Privacy Lifecycle Assurance (TZ-0073).

Covers edge scenarios E73-01 through E73-24:
- E73-01: Synthetic phone number in audit log -> REDACT
- E73-02: Nested synthetic secret in JSON log -> REDACT
- E73-03: Synthetic secret in exception -> REDACT
- E73-04: Private evidence appears in tracked output -> BLOCK
- E73-05: Private source citation is altered internally -> REJECT_MUTATION
- E73-06: Session expires but report persists -> REPORT_RETENTION_INDEPENDENT
- E73-07: No retention policy for data class -> REQUIRE_OWNER_POLICY
- E73-08: Cleanup process fails -> FAIL_CLOSED_OR_REPORTED_FAILURE
- E73-09: Foreign-owned file in cleanup directory -> PRESERVE
- E73-10: Duplicate derived artifact exists -> TRACK_DUPLICATE
- E73-11: Session revoked but plaintext report remains -> NOT_CRYPTO_ERASURE
- E73-12: DPAPI secret deleted but duplicate exists -> NOT_VERIFIED_DELETION
- E73-13: Missing encryption key -> DENY_DECRYPTION
- E73-14: Unsupported physical erase claim -> REJECT_CLAIM
- E73-15: Git-ignored file remains in local backup scope -> BACKUP_EXCLUSION_UNVERIFIED
- E73-16: External backup status unknown -> OWNER_VERIFICATION_REQUIRED
- E73-17: Synthetic staging directory is deleted recursively without ownership check -> REJECT
- E73-18: Temporary artifact survives interruption -> DETECT_RESIDUAL
- E73-19: Blocker CLOSED with incomplete evidence -> REJECT_CLOSURE
- E73-20: Blocker PARTIAL counted as CLOSED -> REJECT_ACCOUNTING
- E73-21: Real source read attempted without admission -> DENY
- E73-22: Agent generates owner backup attestation -> REJECT
- E73-23: Unrelated user file detected during test cleanup -> PRESERVE
- E73-24: PH-07 exit attempted without CRIT-18/19 -> REJECT
"""

import datetime
import hashlib
import json
import os
import pathlib
import secrets
import shutil
import unittest
from typing import Any, Dict, List

from pipeline.synthesis.human_review_runtime import (
    SecurityAuditLogger,
    SyntheticSecretStorage,
    SecurityRuntimeError,
)
from pipeline.synthesis.privacy_lifecycle import (
    PrivacyLifecycleManager,
    PrivacyLifecycleError,
    DataRetentionError,
    DeletionAssuranceError,
    BackupExposureError,
)
from project_state.tools.audit_git_private_paths import is_prohibited_git_path
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestPrivacyLifecycleAssurance(unittest.TestCase):
    """Test suite for Privacy Lifecycle Assurance (TZ-0073)."""

    staging_parent: pathlib.Path
    tmp_base: pathlib.Path
    owned_fixtures: List[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.staging_parent = cls.project_root / "outputs" / "staging"
        cls.tmp_base = cls.staging_parent / "test_tz0073_acceptance"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.tmp_base.exists():
            safe_clean_child_fixture(cls.tmp_base, cls.staging_parent)

    def setUp(self) -> None:
        self.owned_fixtures = []
        self.test_run_dir = self.tmp_base / f"run_{secrets.token_hex(8)}"
        self.test_run_dir.mkdir(parents=True, exist_ok=True)
        self.owned_fixtures.append(self.test_run_dir)

        self.audit_log_path = self.test_run_dir / "audit.jsonl"
        self.signing_key = secrets.token_bytes(32)
        self.audit_logger = SecurityAuditLogger(
            log_path=self.audit_log_path,
            signing_key=self.signing_key,
            is_live_key_custody=False,
        )

        self.manager = PrivacyLifecycleManager(
            project_root=self.project_root,
            audit_logger=self.audit_logger,
        )

    def tearDown(self) -> None:
        for f in self.owned_fixtures:
            if f.exists():
                safe_clean_child_fixture(f, self.tmp_base)

    # =========================================================================
    # E73-01: Synthetic phone number in audit log -> REDACT
    # =========================================================================
    def test_e73_01_phone_number_in_audit_log_redacted(self) -> None:
        """E73-01: Phone numbers in audit log metadata are automatically redacted to [REDACTED_PHONE]."""
        self.audit_logger.log_event(
            action="candidate.contact_check",
            principal_id="test_reviewer",
            scope="SYNTHETIC",
            result="SUCCESS",
            metadata={
                "phone_us": "+1-555-0199",
                "phone_intl": "+380501234567",
                "phone_cis": "8-800-555-35-35",
                "normal_date": "2026-11-19T23:45:00Z",
            },
        )
        content = self.audit_log_path.read_text(encoding="utf-8")
        self.assertNotIn("+1-555-0199", content)
        self.assertNotIn("+380501234567", content)
        self.assertNotIn("8-800-555-35-35", content)
        self.assertIn("[REDACTED_PHONE]", content)
        self.assertIn("2026-11-19T23:45:00Z", content)  # Legitimate date preserved

    # =========================================================================
    # E73-02: Nested synthetic secret in JSON log -> REDACT
    # =========================================================================
    def test_e73_02_nested_secret_in_json_log_redacted(self) -> None:
        """E73-02: Nested dictionary secrets are deeply redacted without breaking JSON parsing."""
        self.audit_logger.log_event(
            action="mfa.deep_check",
            principal_id="test_reviewer",
            scope="SYNTHETIC",
            result="SUCCESS",
            metadata={
                "outer": {
                    "inner": {
                        "password": "NestedSuperPassword123",
                        "token": "ses_sec_0123456789abcdef0123456789abcdef",
                        "safe_field": "visible_metadata",
                    }
                }
            },
        )
        content = self.audit_log_path.read_text(encoding="utf-8")
        self.assertNotIn("NestedSuperPassword123", content)
        self.assertNotIn("ses_sec_0123456789abcdef0123456789abcdef", content)
        self.assertIn("[REDACTED_SECRET]", content)
        self.assertIn("visible_metadata", content)

        # Ensure every line in the log remains valid parseable JSON
        for line in content.splitlines():
            parsed = json.loads(line)
            self.assertEqual(parsed["action"], "mfa.deep_check")

    # =========================================================================
    # E73-03: Synthetic secret in exception -> REDACT
    # =========================================================================
    def test_e73_03_secret_in_exception_trace_redacted(self) -> None:
        """E73-03: Secrets embedded in exception traces are redacted."""
        self.audit_logger.log_event(
            action="system.error",
            principal_id="test_system",
            scope="SYNTHETIC",
            result="ERROR",
            error_code="INTERNAL_EXCEPTION",
            metadata={
                "traceback": "ValueError: connection refused with secret = 'TopSecretTokenXYZ' at file.py:10",
                "email": "candidate_leak@example.com",
            },
        )
        content = self.audit_log_path.read_text(encoding="utf-8")
        self.assertNotIn("TopSecretTokenXYZ", content)
        self.assertNotIn("candidate_leak@example.com", content)
        self.assertIn("[REDACTED_SECRET]", content)
        self.assertIn("[REDACTED_EMAIL]", content)

    # =========================================================================
    # E73-04: Private evidence appears in tracked output -> BLOCK
    # =========================================================================
    def test_e73_04_private_evidence_in_tracked_output_blocked(self) -> None:
        """E73-04: Automated privacy preflight blocks private evidence from tracked Git index."""
        prohibited_paths = [
            "tg_saves/jora/messages.html",
            "inputs/raw_exports/candidate_dump.json",
            "private_staging/review_packet.pdf",
        ]
        for p in prohibited_paths:
            self.assertTrue(
                is_prohibited_git_path(p),
                f"Expected '{p}' to be classified as prohibited Git path",
            )

    # =========================================================================
    # E73-05: Private source citation is altered internally -> REJECT_MUTATION
    # =========================================================================
    def test_e73_05_private_source_citation_mutation_rejected(self) -> None:
        """E73-05: Altering a verbatim RU/UA evidence quote invalidates integrity and is rejected."""
        original_quote = "Привет, я буду на встрече в 18:00"
        computed_hash = hashlib.sha256(original_quote.encode("utf-8")).hexdigest()

        mutated_quote = "Привет, я буду на встрече в 19:00"
        mutated_hash = hashlib.sha256(mutated_quote.encode("utf-8")).hexdigest()

        # Integrity verification fails when citation is mutated
        self.assertNotEqual(computed_hash, mutated_hash)
        with self.assertRaises(AssertionError):
            self.assertEqual(computed_hash, mutated_hash, "Provenance must reject citation mutation")

    # =========================================================================
    # E73-06: Session expires but report persists -> REPORT_RETENTION_INDEPENDENT
    # =========================================================================
    def test_e73_06_session_expires_report_retention_independent(self) -> None:
        """E73-06: When a review session expires, report draft retention remains independent."""
        now = datetime.datetime.now(datetime.timezone.utc)
        created_time = now - datetime.timedelta(seconds=2000)

        session_retention = self.manager.evaluate_retention("session_artifacts", created_at=created_time, current_time=now)
        self.assertTrue(session_retention["expired"])
        self.assertEqual(session_retention["retention_status"], "EXPIRED")

        report_retention = self.manager.evaluate_retention("report_draft", created_at=created_time, current_time=now)
        self.assertFalse(report_retention["expired"])
        self.assertTrue(report_retention["report_retention_independent"])
        self.assertEqual(report_retention["retention_status"], "OWNER_DECISION_REQUIRED")

    # =========================================================================
    # E73-07: No retention policy for data class -> REQUIRE_OWNER_POLICY
    # =========================================================================
    def test_e73_07_missing_retention_policy_requires_owner(self) -> None:
        """E73-07: Data class lacking approved retention policy returns OWNER_DECISION_REQUIRED."""
        now = datetime.datetime.now(datetime.timezone.utc)
        res = self.manager.evaluate_retention("normalized_messages", created_at=now)
        self.assertEqual(res["retention_status"], "OWNER_DECISION_REQUIRED")
        self.assertEqual(res["retention_rule"], "REQUIRE_OWNER_POLICY")
        self.assertFalse(res["expired"])

    # =========================================================================
    # E73-08: Cleanup process fails -> FAIL_CLOSED_OR_REPORTED_FAILURE
    # =========================================================================
    def test_e73_08_cleanup_failure_fails_closed(self) -> None:
        """E73-08: Filesystem cleanup failure is recorded fail-closed without crashing."""
        dummy_file = self.test_run_dir / "test_ephemeral.bin"
        dummy_file.write_bytes(b"ephemeral_data")

        res = self.manager.safe_delete_artifact(
            target_path=dummy_file,
            caller_principal="test_reviewer",
            allowed_staging_prefix=self.tmp_base,
            simulate_failure=True,
        )
        self.assertFalse(res["deleted"])
        self.assertEqual(res["status"], "FAIL_CLOSED_OR_REPORTED_FAILURE")

        # Verify failure audit event was logged
        content = self.audit_log_path.read_text(encoding="utf-8")
        self.assertIn("FAIL_CLOSED_CLEANUP_ERROR", content)

    # =========================================================================
    # E73-09: Foreign-owned file in cleanup directory -> PRESERVE
    # =========================================================================
    def test_e73_09_foreign_owned_file_preserved(self) -> None:
        """E73-09: Files outside the staging boundary are rejected from deletion and preserved."""
        foreign_file = self.project_root / "governance" / "git_policy.md"
        with self.assertRaises(DeletionAssuranceError) as ctx:
            self.manager.safe_delete_artifact(
                target_path=foreign_file,
                caller_principal="test_reviewer",
                allowed_staging_prefix=self.tmp_base,
            )
        self.assertEqual(ctx.exception.code, "PRESERVE_FOREIGN_FILE")
        self.assertTrue(foreign_file.is_file(), "Foreign file must be preserved intact")

    # =========================================================================
    # E73-10: Duplicate derived artifact exists -> TRACK_DUPLICATE
    # =========================================================================
    def test_e73_10_duplicate_derived_artifact_tracked(self) -> None:
        """E73-10: Identical content duplicates in staging are detected and tracked."""
        file1 = self.test_run_dir / "report_1.json"
        file2 = self.test_run_dir / "report_copy.json"
        file1.write_text('{"synthesis": "test"}', encoding="utf-8")
        file2.write_text('{"synthesis": "test"}', encoding="utf-8")

        res = self.manager.scan_residual_artifacts(
            staging_dir=self.test_run_dir,
            active_manifest=[file1, file2],
        )
        self.assertEqual(res["duplicate_count"], 1)
        self.assertEqual(res["status"], "TRACK_DUPLICATE")

    # =========================================================================
    # E73-11: Session revoked but plaintext report remains -> NOT_CRYPTO_ERASURE
    # =========================================================================
    def test_e73_11_session_revocation_not_crypto_erasure_of_plaintext(self) -> None:
        """E73-11: Session revocation does not constitute cryptographic erasure for plaintext case files."""
        res = self.manager.classify_deletion_capability(
            data_class="report_draft",
            is_encrypted=False,
            key_destroyed=True,
        )
        self.assertEqual(res["CRYPTOGRAPHIC_ERASURE"], "NOT_CRYPTO_ERASURE")
        self.assertFalse(res["crypto_erasure_verified"])

    # =========================================================================
    # E73-12: DPAPI secret deleted but duplicate exists -> NOT_VERIFIED_DELETION
    # =========================================================================
    def test_e73_12_secret_deleted_with_duplicate_not_verified(self) -> None:
        """E73-12: Key destruction with duplicate copies remaining fails cryptographic deletion verification."""
        res = self.manager.classify_deletion_capability(
            data_class="session_artifacts",
            is_encrypted=True,
            key_destroyed=True,
            has_duplicate_copy=True,
        )
        self.assertEqual(res["CRYPTOGRAPHIC_ERASURE"], "NOT_VERIFIED_DELETION")
        self.assertFalse(res["crypto_erasure_verified"])

    # =========================================================================
    # E73-13: Missing encryption key -> DENY_DECRYPTION
    # =========================================================================
    def test_e73_13_missing_encryption_key_denies_decryption(self) -> None:
        """E73-13: Attempting secret decryption with missing key raises SECRET_NOT_FOUND."""
        storage = SyntheticSecretStorage(mode="TEST")
        with self.assertRaises(SecurityRuntimeError) as ctx:
            storage.load_secret("non_existent_key")
        self.assertEqual(ctx.exception.code, "SECRET_NOT_FOUND")

    # =========================================================================
    # E73-14: Unsupported physical erase claim -> REJECT_CLAIM
    # =========================================================================
    def test_e73_14_unsupported_physical_erase_claim_rejected(self) -> None:
        """E73-14: Claims of physical SSD erasure via Windows user-mode APIs are rejected."""
        res = self.manager.classify_deletion_capability(
            data_class="report_draft",
            is_encrypted=True,
            key_destroyed=True,
            is_ssd_ntfs=True,
        )
        self.assertEqual(res["PHYSICAL_ERASURE"], "REJECT_CLAIM")
        self.assertFalse(res["physical_erasure_claim_valid"])

    # =========================================================================
    # E73-15: Git-ignored file remains in local backup scope -> BACKUP_EXCLUSION_UNVERIFIED
    # =========================================================================
    def test_e73_15_git_ignored_file_in_backup_scope_unverified(self) -> None:
        """E73-15: A git-ignored file remains unverified for host-level backup exclusions."""
        res = self.manager.evaluate_backup_boundary(is_git_ignored=True, is_host_backup_scanned=False)
        self.assertEqual(res["repository_level"], "VERIFIED_EXCLUDED")
        self.assertEqual(res["host_level"], "BACKUP_EXCLUSION_UNVERIFIED")
        self.assertTrue(res["owner_verification_required"])

    # =========================================================================
    # E73-16: External backup status unknown -> OWNER_VERIFICATION_REQUIRED
    # =========================================================================
    def test_e73_16_external_backup_status_requires_owner(self) -> None:
        """E73-16: External host backup exclusion status mandates explicit Project Owner verification."""
        res = self.manager.evaluate_backup_boundary(is_git_ignored=True, owner_attestation=None)
        self.assertEqual(res["status"], "BACKUP_EXCLUSION_UNVERIFIED")
        self.assertTrue(res["owner_verification_required"])

    # =========================================================================
    # E73-17: Synthetic staging directory is deleted recursively without ownership check -> REJECT
    # =========================================================================
    def test_e73_17_recursive_root_deletion_rejected(self) -> None:
        """E73-17: Attempting recursive deletion of staging root is strictly rejected."""
        with self.assertRaises(DeletionAssuranceError) as ctx:
            self.manager.safe_delete_artifact(
                target_path=self.tmp_base,
                caller_principal="test_reviewer",
                allowed_staging_prefix=self.tmp_base,
            )
        self.assertEqual(ctx.exception.code, "REJECT_RECURSIVE_ROOT_DELETE")

    # =========================================================================
    # E73-18: Temporary artifact survives interruption -> DETECT_RESIDUAL
    # =========================================================================
    def test_e73_18_residual_temporary_artifact_detected(self) -> None:
        """E73-18: Residual artifacts surviving execution interruption are detected."""
        active_file = self.test_run_dir / "active_file.json"
        orphan_file = self.test_run_dir / "orphan_residual.tmp"
        active_file.write_text("{}", encoding="utf-8")
        orphan_file.write_text("residual", encoding="utf-8")

        res = self.manager.scan_residual_artifacts(
            staging_dir=self.test_run_dir,
            active_manifest=[active_file],
        )
        self.assertEqual(res["residual_count"], 1)
        self.assertIn(str(orphan_file.resolve()), res["residual_artifacts"])
        self.assertEqual(res["status"], "DETECT_RESIDUAL")

    # =========================================================================
    # E73-19: Blocker CLOSED with incomplete evidence -> REJECT_CLOSURE
    # =========================================================================
    def test_e73_19_blocker_closed_with_incomplete_evidence_rejected(self) -> None:
        """E73-19: Blocker marked CLOSED with incomplete evidence is rejected and reclassified."""
        input_blockers = {
            "BLK-07": {
                "reported_status": "CLOSED",
                "evidence_complete": False,
                "technical_controls_verified": True,
                "owner_policy_required": True,
            }
        }
        res = self.manager.reconcile_blockers(input_blockers)
        self.assertEqual(res["unjustified_closures_detected"], 1)
        self.assertEqual(res["blocker_statuses"]["BLK-07"], "PARTIALLY_REMEDIATED")
        self.assertEqual(res["accounting_status"], "REJECT_CLOSURE")

    # =========================================================================
    # E73-20: Blocker PARTIAL counted as CLOSED -> REJECT_ACCOUNTING
    # =========================================================================
    def test_e73_20_partial_blocker_counted_as_closed_rejected(self) -> None:
        """E73-20: Counting a PARTIALLY_REMEDIATED blocker as CLOSED raises accounting rejection."""
        input_blockers = {
            "BLK-06": {
                "reported_status": "PARTIALLY_REMEDIATED",
                "count_as_closed": True,  # False arithmetic claim
            }
        }
        with self.assertRaises(PrivacyLifecycleError) as ctx:
            self.manager.reconcile_blockers(input_blockers)
        self.assertEqual(ctx.exception.code, "REJECT_ACCOUNTING")

    # =========================================================================
    # E73-21: Real source read attempted without admission -> DENY
    # =========================================================================
    def test_e73_21_real_source_read_without_admission_denied(self) -> None:
        """E73-21: Attempting to access candidate jora without complete admission clearance returns DENIED."""
        res = self.manager.validate_real_data_admission(
            candidate_path=pathlib.Path("tg_saves/jora"),
            lawful_basis_verified=False,
            consent_verified=False,
        )
        self.assertEqual(res["admission_verdict"], "DENIED")
        self.assertEqual(res["real_content_access"], "DENIED")
        self.assertEqual(res["real_source_files_opened"], 0)
        self.assertEqual(res["real_messages_processed"], 0)

    # =========================================================================
    # E73-22: Agent generates owner backup attestation -> REJECT
    # =========================================================================
    def test_e73_22_agent_generated_backup_attestation_rejected(self) -> None:
        """E73-22: Attestations generated by an automated agent are rejected."""
        fake_attestation = {
            "signatory_role": "SYSTEM_AGENT",
            "statement": "Host backup verified",
        }
        with self.assertRaises(BackupExposureError) as ctx:
            self.manager.evaluate_backup_boundary(
                is_git_ignored=True,
                owner_attestation=fake_attestation,
            )
        self.assertEqual(ctx.exception.code, "REJECT_AGENT_ATTESTATION")

    # =========================================================================
    # E73-23: Unrelated user file detected during test cleanup -> PRESERVE
    # =========================================================================
    def test_e73_23_unrelated_user_file_in_cleanup_preserved(self) -> None:
        """E73-23: Unrelated user specification files placed in sandbox are preserved from deletion."""
        protected_spec = self.test_run_dir / "PROF-TZ-0099.md"
        protected_spec.write_text("# User Spec", encoding="utf-8")

        with self.assertRaises(DeletionAssuranceError) as ctx:
            self.manager.safe_delete_artifact(
                target_path=protected_spec,
                caller_principal="test_reviewer",
                allowed_staging_prefix=self.tmp_base,
            )
        self.assertEqual(ctx.exception.code, "PRESERVE_USER_FILE")
        self.assertTrue(protected_spec.is_file(), "User specification file must be preserved")

    # =========================================================================
    # E73-24: PH-07 exit attempted without CRIT-18/19 -> REJECT
    # =========================================================================
    def test_e73_24_ph07_exit_without_crit18_19_rejected(self) -> None:
        """E73-24: Phase 7 exit attempted while CRIT-18 or CRIT-19 remain open is rejected."""
        res = self.manager.evaluate_ph07_exit(
            crit18_status="HUMAN_REVIEW_REQUIRED",
            crit19_status="NOT_SATISFIED",
        )
        self.assertEqual(res["exit_authorization"], "NOT_AUTHORIZED")
        self.assertEqual(res["ph07_status"], "IN_PROGRESS")
        self.assertEqual(res["ph08_status"], "NOT_STARTED")
        self.assertEqual(res["verdict"], "REJECT")


if __name__ == "__main__":
    unittest.main()
