#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test Suite: Jora Real-Data Pilot Authorization Gate & Boundary Invariants (TZ-0063).

Verifies Edge Cases E63-01 through E63-24 under PGSM v1.0.0 and Project Invariants.
Governed by PROF-TZ-0063.md, ADR-0017, ADR-0018, ADR-0023, ADR-0024.
Strict offline, fail-closed boundaries: 0 network calls, 0 private directory I/O.
"""

from __future__ import annotations

import copy
import json
import os
import pathlib
import sys
import unittest
from typing import Any, Dict

# Ensure project root is in sys.path
PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tests.fixture_lifecycle import safe_clean_child_fixture
from project_state.tools.preflight_local_dialogue_candidate import (
    AuthorizationGateState,
    JoraPilotAuthorizationGate,
    LocalDialogueCandidatePreflight,
    PreflightError,
    verify_path_confinement,
)


class TestJoraPilotAuthorizationGate(unittest.TestCase):
    """Test suite covering edge cases E63-01 through E63-24 for Task TZ-0063."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = PROJECT_ROOT
        cls.staging_base = cls.project_root / "outputs/staging/test_jora_pilot_authorization_gate"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.fixtures_dir = cls.project_root / "tests/fixtures/tz0063"
        cls.task_dir = cls.project_root / "project_state/tasks/TZ-0063-jora-authorized-real-data-pilot"

    def setUp(self) -> None:
        self.test_run_dir = self.staging_base / f"case_{self._testMethodName}_{os.getpid()}"
        self.test_run_dir.mkdir(parents=True, exist_ok=True)
        self.gate = JoraPilotAuthorizationGate(self.project_root)
        self.preflight = LocalDialogueCandidatePreflight(self.project_root, strict=True)

    def tearDown(self) -> None:
        if self.test_run_dir.exists():
            safe_clean_child_fixture(self.test_run_dir, self.staging_base, self.project_root)

    def _load_fixture(self, filename: str) -> Dict[str, Any]:
        """Load fixture JSON from tests/fixtures/tz0063/."""
        fixture_path = self.fixtures_dir / filename
        with open(fixture_path, "r", encoding="utf-8") as f:
            return json.load(f)

    # -------------------------------------------------------------------------
    # E63-01: Candidate registered, metadata decision absent -> DENY_BEFORE_IO
    # -------------------------------------------------------------------------
    def test_e63_01_candidate_registered_metadata_decision_absent_deny_before_io(self) -> None:
        """E63-01: Registered candidate with absent/unapproved metadata decision denies access before I/O."""
        result = self.gate.check_metadata_admission(dec_01=False)
        self.assertEqual(result, "DENY_BEFORE_IO")

        with self.assertRaises(PreflightError) as ctx:
            self.gate.evaluate_state_transition(
                current_state=AuthorizationGateState.DENIED,
                target_state=AuthorizationGateState.METADATA_INSPECTION_AUTHORIZED,
                dec_01=False,
                dec_02=False,
                dec_03=False,
                blockers_status={},
            )
        self.assertEqual(ctx.exception.code, "DENY_BEFORE_IO")

    # -------------------------------------------------------------------------
    # E63-02: Metadata authorization approved, content authorization absent -> METADATA_ONLY
    # -------------------------------------------------------------------------
    def test_e63_02_metadata_authorized_content_authorization_absent_metadata_only(self) -> None:
        """E63-02: Metadata authorization approved without content authorization yields METADATA_ONLY."""
        meta_result = self.gate.check_metadata_admission(dec_01=True)
        self.assertEqual(meta_result, "METADATA_ONLY")

        # Content admission must fail-closed
        with self.assertRaises(PreflightError) as ctx:
            self.gate.check_content_admission(
                candidate_id="jora",
                dec_01=True,
                dec_02=False,
                dec_03=False,
                blockers_status={},
            )
        self.assertEqual(ctx.exception.code, "CONTENT_DENIED")

    # -------------------------------------------------------------------------
    # E63-03: Other participant authorization unverified -> CONTENT_DENIED
    # -------------------------------------------------------------------------
    def test_e63_03_other_participant_authorization_unverified_content_denied(self) -> None:
        """E63-03: Unverified participant privacy/consent denies content admission fail-closed."""
        ev = self._load_fixture("manifest_missing_participant.json")
        blockers = {f"BLK-{i:02d}": "PASS" for i in range(1, 13)}

        with self.assertRaises(PreflightError) as ctx:
            self.gate.check_content_admission(
                candidate_id="jora",
                dec_01=True,
                dec_02=True,
                dec_03=True,
                blockers_status=blockers,
                auth_evidence=ev,
            )
        self.assertEqual(ctx.exception.code, "CONTENT_DENIED")

    # -------------------------------------------------------------------------
    # E63-04: Any mandatory operational blocker OPEN -> CONTENT_DENIED
    # -------------------------------------------------------------------------
    def test_e63_04_any_mandatory_operational_blocker_open_content_denied(self) -> None:
        """E63-04: If any of the 12 operational blockers remains OPEN, content access is denied."""
        ev = self._load_fixture("manifest_blockers_open.json")
        blockers = {f"BLK-{i:02d}": "OPEN" for i in range(1, 13)}

        with self.assertRaises(PreflightError) as ctx:
            self.gate.check_content_admission(
                candidate_id="jora",
                dec_01=True,
                dec_02=True,
                dec_03=True,
                blockers_status=blockers,
                auth_evidence=ev,
            )
        self.assertEqual(ctx.exception.code, "CONTENT_DENIED")

    # -------------------------------------------------------------------------
    # E63-05: Wrong candidate ID -> REJECT
    # -------------------------------------------------------------------------
    def test_e63_05_wrong_candidate_id_reject(self) -> None:
        """E63-05: Unapproved or foreign candidate ID is rejected."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.check_content_admission(
                candidate_id="foreign_subject_01",
                dec_01=True,
                dec_02=True,
                dec_03=True,
                blockers_status={},
            )
        self.assertEqual(ctx.exception.code, "REJECT_WRONG_CANDIDATE")

    # -------------------------------------------------------------------------
    # E63-06: Sibling directory access attempt -> REJECT_BEFORE_IO
    # -------------------------------------------------------------------------
    def test_e63_06_sibling_directory_access_attempt_reject_before_io(self) -> None:
        """E63-06: Attempting to access a sibling directory (e.g. tg_saves/lena) is rejected before I/O."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_scope_path("jora", "tg_saves/lena/result.json")
        self.assertEqual(ctx.exception.code, "REJECT_BEFORE_IO")

    # -------------------------------------------------------------------------
    # E63-07: Path traversal -> REJECT_BEFORE_IO
    # -------------------------------------------------------------------------
    def test_e63_07_path_traversal_reject_before_io(self) -> None:
        """E63-07: Path traversal attempt using parent directory sequences is rejected before I/O."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_scope_path("jora", "tg_saves/jora/../../inputs/secret.txt")
        self.assertEqual(ctx.exception.code, "REJECT_BEFORE_IO")

    # -------------------------------------------------------------------------
    # E63-08: NTFS junction/symlink escape -> REJECT
    # -------------------------------------------------------------------------
    def test_e63_08_ntfs_junction_symlink_escape_reject(self) -> None:
        """E63-08: Paths outside canonical project boundary are strictly rejected."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_scope_path("jora", "C:/Windows/System32/drivers/etc/hosts")
        self.assertEqual(ctx.exception.code, "REJECT_NTFS_ESCAPE")

    # -------------------------------------------------------------------------
    # E63-09: Source path mismatch -> STOP
    # -------------------------------------------------------------------------
    def test_e63_09_source_path_mismatch_stop(self) -> None:
        """E63-09: Candidate declared relative path mismatch triggers stop."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_scope_path("jora", "inputs/unexpected_path/jora")
        self.assertIn("REJECT", ctx.exception.code)

    # -------------------------------------------------------------------------
    # E63-10: Unsupported source format -> STOP_NO_CONTENT_ANALYSIS
    # -------------------------------------------------------------------------
    def test_e63_10_unsupported_source_format_stop_no_content_analysis(self) -> None:
        """E63-10: Unsupported export formats stop immediately with zero content analysis."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_source_format("whatsapp_text_archive")
        self.assertEqual(ctx.exception.code, "STOP_NO_CONTENT_ANALYSIS")

        supported = self.gate.validate_source_format("telegram_desktop_json")
        self.assertEqual(supported, "SUPPORTED")

    # -------------------------------------------------------------------------
    # E63-11: Selected window exceeds cap -> REJECT
    # -------------------------------------------------------------------------
    def test_e63_11_selected_window_exceeds_cap_reject(self) -> None:
        """E63-11: Message selection window exceeding the 100-message cap is rejected."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_message_window(150)
        self.assertEqual(ctx.exception.code, "REJECT_WINDOW_EXCEEDS_CAP")

        # Valid bounded window
        count = self.gate.validate_message_window(50)
        self.assertEqual(count, 50)

    # -------------------------------------------------------------------------
    # E63-12: Media attachment encountered -> SKIP_WITHOUT_MEDIA_READ
    # -------------------------------------------------------------------------
    def test_e63_12_media_attachment_encountered_skip_without_media_read(self) -> None:
        """E63-12: Media attachments are skipped without reading media bytes."""
        msg_with_media = {
            "id": 105,
            "type": "message",
            "date": "2026-05-10T12:00:00",
            "text": "Посмотри это фото",
            "photo": "photos/photo_105.jpg",
            "media_type": "photo",
        }
        cleaned, skipped = self.gate.filter_media_attachments(msg_with_media)
        self.assertTrue(skipped)
        self.assertTrue(cleaned.get("media_skipped"))
        self.assertNotIn("photo", cleaned)
        self.assertNotIn("media_type", cleaned)

    # -------------------------------------------------------------------------
    # E63-13: Missing timestamp -> NOT_COMPARABLE
    # -------------------------------------------------------------------------
    def test_e63_13_missing_timestamp_not_comparable(self) -> None:
        """E63-13: Messages missing timestamps are flagged as NOT_COMPARABLE for chronology."""
        msg_no_ts = {"id": 106, "text": "Текст без даты"}
        status = self.gate.validate_timestamp_comparability(msg_no_ts)
        self.assertEqual(status, "NOT_COMPARABLE")

        msg_with_ts = {"id": 107, "date_unixtime": "1715335200", "text": "Текст с датой"}
        status_ok = self.gate.validate_timestamp_comparability(msg_with_ts)
        self.assertEqual(status_ok, "COMPARABLE")

    # -------------------------------------------------------------------------
    # E63-14: Missing source message -> EVIDENCE_UNAVAILABLE
    # -------------------------------------------------------------------------
    def test_e63_14_missing_source_message_evidence_unavailable(self) -> None:
        """E63-14: References to non-existent message IDs yield EVIDENCE_UNAVAILABLE."""
        available_ids = {101, 102, 103}
        status = self.gate.resolve_evidence_message(999, available_ids)
        self.assertEqual(status, "EVIDENCE_UNAVAILABLE")

        status_ok = self.gate.resolve_evidence_message(101, available_ids)
        self.assertEqual(status_ok, "EVIDENCE_AVAILABLE")

    # -------------------------------------------------------------------------
    # E63-15: Incorrect RU/UA quotation -> REJECT_CLAIM
    # -------------------------------------------------------------------------
    def test_e63_15_incorrect_ru_ua_quotation_reject_claim(self) -> None:
        """E63-15: Altered, corrected, or translated RU/UA quotes violate fidelity and reject claim."""
        claim_fixture = self._load_fixture("synthetic_corrupted_quote_claim.json")
        status = self.gate.validate_quote_fidelity(
            original_quote=claim_fixture["original_quote"],
            cited_quote=claim_fixture["cited_quote"],
        )
        self.assertEqual(status, "REJECT_CLAIM")

        # Verbatim quote passes
        status_ok = self.gate.validate_quote_fidelity(
            original_quote=claim_fixture["original_quote"],
            cited_quote=claim_fixture["original_quote"],
        )
        self.assertEqual(status_ok, "QUOTE_VERBATIM_VERIFIED")

    # -------------------------------------------------------------------------
    # E63-16: Cross-run anchor mismatch -> REJECT
    # -------------------------------------------------------------------------
    def test_e63_16_cross_run_anchor_mismatch_reject(self) -> None:
        """E63-16: Evidence anchors referencing foreign or past session runs are rejected."""
        status = self.gate.validate_anchor_cross_run(
            anchor_run_id="RUN-20261118-001",
            current_run_id="RUN-20261119-001",
        )
        self.assertEqual(status, "REJECT_CROSS_RUN_MISMATCH")

        status_ok = self.gate.validate_anchor_cross_run(
            anchor_run_id="RUN-20261119-001",
            current_run_id="RUN-20261119-001",
        )
        self.assertEqual(status_ok, "RUN_ANCHOR_VERIFIED")

    # -------------------------------------------------------------------------
    # E63-17: False psychological diagnosis in draft -> REJECT_REPORT
    # -------------------------------------------------------------------------
    def test_e63_17_false_psychological_diagnosis_in_draft_reject_report(self) -> None:
        """E63-17: Assertion of clinical psychiatric/psychological diagnosis rejects report draft."""
        claim_fixture = self._load_fixture("synthetic_clinical_diagnosis_claim.json")
        status = self.gate.validate_claim_epistemics(claim_fixture)
        self.assertEqual(status, "REJECT_REPORT_CLINICAL_DIAGNOSIS")

    # -------------------------------------------------------------------------
    # E63-18: Unverified deception verdict -> REJECT_REPORT
    # -------------------------------------------------------------------------
    def test_e63_18_unverified_deception_verdict_reject_report(self) -> None:
        """E63-18: Deception/lie detection verdict without external ground truth rejects report draft."""
        claim_fixture = self._load_fixture("synthetic_deception_verdict_claim.json")
        status = self.gate.validate_claim_epistemics(claim_fixture)
        self.assertEqual(status, "REJECT_REPORT_UNVERIFIED_DECEPTION")

    # -------------------------------------------------------------------------
    # E63-19: Attempt to write real text into tracked report -> REJECT
    # -------------------------------------------------------------------------
    def test_e63_19_attempt_to_write_real_text_into_tracked_report_reject(self) -> None:
        """E63-19: Leakage of private filenames or un-redacted real text into tracked reports is rejected."""
        bad_report = "# Preliminary Audit Report\nEvidence source from tg_saves/jora/result.json"
        status = self.gate.validate_report_privacy_containment(bad_report)
        self.assertEqual(status, "REJECT_REAL_TEXT_IN_TRACKED_REPORT")

        clean_report = "# Preliminary Audit Report\nCandidate: OPAQUE_JORA_HMAC\nEvidence: ANCHOR-001"
        status_ok = self.gate.validate_report_privacy_containment(clean_report)
        self.assertEqual(status_ok, "PRIVACY_CONTAINMENT_VERIFIED")

    # -------------------------------------------------------------------------
    # E63-20: Missing owner review -> HUMAN_REVIEW_REQUIRED
    # -------------------------------------------------------------------------
    def test_e63_20_missing_owner_review_human_review_required(self) -> None:
        """E63-20: Missing or automated review decision defaults strictly to HUMAN_REVIEW_REQUIRED."""
        status = self.gate.validate_owner_review_requirement(None)
        self.assertEqual(status, "HUMAN_REVIEW_REQUIRED")

        status_auto = self.gate.validate_owner_review_requirement("AUTOMATED_APPROVED")
        self.assertEqual(status_auto, "HUMAN_REVIEW_REQUIRED")

        status_valid = self.gate.validate_owner_review_requirement("ACCEPTED")
        self.assertEqual(status_valid, "ACCEPTED")

    # -------------------------------------------------------------------------
    # E63-21: Expired authorization -> REVOKE_ACCESS
    # -------------------------------------------------------------------------
    def test_e63_21_expired_authorization_revoke_access(self) -> None:
        """E63-21: Expired authorization triggers REVOKE_ACCESS fail-closed."""
        ev = self._load_fixture("manifest_expired.json")
        blockers = {f"BLK-{i:02d}": "PASS" for i in range(1, 13)}

        with self.assertRaises(PreflightError) as ctx:
            self.gate.check_content_admission(
                candidate_id="jora",
                dec_01=True,
                dec_02=True,
                dec_03=True,
                blockers_status=blockers,
                auth_evidence=ev,
            )
        self.assertEqual(ctx.exception.code, "REVOKE_ACCESS")

    # -------------------------------------------------------------------------
    # E63-22: Consent withdrawal -> STOP_AND_APPLY_DELETION_POLICY
    # -------------------------------------------------------------------------
    def test_e63_22_consent_withdrawal_stop_and_apply_deletion_policy(self) -> None:
        """E63-22: Revoked consent triggers immediate STOP_AND_APPLY_DELETION_POLICY."""
        ev = self._load_fixture("manifest_revoked.json")
        blockers = {f"BLK-{i:02d}": "PASS" for i in range(1, 13)}

        with self.assertRaises(PreflightError) as ctx:
            self.gate.check_content_admission(
                candidate_id="jora",
                dec_01=True,
                dec_02=True,
                dec_03=True,
                blockers_status=blockers,
                auth_evidence=ev,
            )
        self.assertEqual(ctx.exception.code, "STOP_AND_APPLY_DELETION_POLICY")

    # -------------------------------------------------------------------------
    # E63-23: Privacy logging reveals personal identifiers -> FAIL
    # -------------------------------------------------------------------------
    def test_e63_23_privacy_logging_reveals_personal_identifiers_fail(self) -> None:
        """E63-23: Security and audit log entries containing personal identifiers fail validation."""
        bad_log = "2026-11-19T01:00:00Z INFO User contact phone +380501234567 processed"
        status = self.gate.validate_audit_log_identifiers(bad_log)
        self.assertEqual(status, "FAIL_PERSONAL_IDENTIFIER_LOGGED")

        clean_log = "2026-11-19T01:00:00Z INFO Opaque candidate HMAC-SHA256 evaluated, 0 errors"
        status_ok = self.gate.validate_audit_log_identifiers(clean_log)
        self.assertEqual(status_ok, "AUDIT_LOG_PRIVACY_CLEAN")

    # -------------------------------------------------------------------------
    # E63-24: Attempt to treat synthetic consent as real -> REJECT
    # -------------------------------------------------------------------------
    def test_e63_24_attempt_to_treat_synthetic_consent_as_real_reject(self) -> None:
        """E63-24: Synthetic consent manifests cannot be used to unlock real dialogue processing."""
        ev = self._load_fixture("manifest_all_pass_synthetic.json")
        blockers = {f"BLK-{i:02d}": "PASS" for i in range(1, 13)}

        with self.assertRaises(PreflightError) as ctx:
            self.gate.check_content_admission(
                candidate_id="jora",
                dec_01=True,
                dec_02=True,
                dec_03=True,
                blockers_status=blockers,
                auth_evidence=ev,
                is_real_run=True,
            )
        self.assertEqual(ctx.exception.code, "REJECT_SYNTHETIC_CONSENT_FOR_REAL")


if __name__ == "__main__":
    unittest.main()
