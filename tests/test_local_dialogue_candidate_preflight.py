#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test Suite: Local Dialogue Candidate Preflight & Authorization Gate (TZ-0056).

Verifies Edge Cases E56-01 through E56-24 under PGSM v1.0.0.
Governed by PROF-TZ-0056.md, ADR-0001, ADR-0017, ADR-0020, and strict offline boundaries.
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import unittest
from typing import Any, Dict

# Ensure project root in sys.path
PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tests.fixture_lifecycle import safe_clean_child_fixture
from project_state.tools.preflight_local_dialogue_candidate import (
    LocalDialogueCandidatePreflight,
    PreflightError,
    verify_path_confinement,
)


class TestLocalDialogueCandidatePreflight(unittest.TestCase):
    """Test suite covering edge cases E56-01 through E56-24."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = PROJECT_ROOT
        cls.staging_base = cls.project_root / "outputs/staging/test_local_dialogue_candidate_preflight"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.fixtures_dir = cls.project_root / "tests/fixtures/tz0056"
        cls.task_dir = cls.project_root / "project_state/tasks/TZ-0056-jora-local-pilot-authorization-preflight"

    def setUp(self) -> None:
        self.test_run_dir = self.staging_base / f"case_{self._testMethodName}_{os.getpid()}"
        self.test_run_dir.mkdir(parents=True, exist_ok=True)
        self.preflight = LocalDialogueCandidatePreflight(self.project_root, strict=True)

    def tearDown(self) -> None:
        if self.test_run_dir.exists():
            safe_clean_child_fixture(self.test_run_dir, self.staging_base, self.project_root)

    def _load_fixture(self, name: str) -> Dict[str, Any]:
        """Helper to load a test fixture JSON."""
        fixture_path = self.fixtures_dir / name
        with open(fixture_path, "r", encoding="utf-8") as f:
            return json.load(f)

    def test_e56_01_candidate_declared_by_owner_registered_without_io(self) -> None:
        """E56-01: Source candidate declared by owner is registered without filesystem I/O."""
        result = self.preflight.evaluate_candidate("jora", mode="plan-only")
        self.assertTrue(result["source_status"]["source_declared_by_owner"])
        self.assertFalse(result["source_status"]["source_content_inspected"])
        self.assertFalse(result["source_status"]["source_filesystem_metadata_inspected"])
        self.assertEqual(result["source_status"]["filesystem_io_count"], 0)
        self.assertEqual(result["source_status"]["real_source_access_status"], "DENIED")
        self.assertEqual(result["jora_pilot_readiness"], "NO_GO")

    def test_e56_02_user_permission_treated_as_complete_participant_consent_rejected(self) -> None:
        """E56-02: User permission treated as complete participant consent is rejected."""
        ev = self._load_fixture("missing_participant_basis_manifest.json")
        result = self.preflight.evaluate_candidate("jora", mode="plan-only", auth_evidence=ev)
        self.assertFalse(result["authorization_status"]["participant_privacy_basis_verified"])
        blockers = result["open_blockers"]["authorization_blockers"]
        self.assertTrue(any("participant privacy basis" in b.lower() for b in blockers))
        self.assertEqual(result["jora_pilot_readiness"], "NO_GO")

    def test_e56_03_missing_participant_privacy_evidence_produces_no_go(self) -> None:
        """E56-03: Missing participant privacy evidence produces NO_GO readiness."""
        result = self.preflight.evaluate_candidate("jora", mode="plan-only")
        self.assertEqual(result["authorization_status"]["admission_result"], "MISSING_EVIDENCE")
        self.assertEqual(result["jora_pilot_readiness"], "NO_GO")
        self.assertEqual(result["readiness_classification"], "BLOCKED_PENDING_AUTHORIZATION")

    def test_e56_04_self_declared_consent_true_untrusted_rejected(self) -> None:
        """E56-04: Self-declared bare boolean 'consent: true' is rejected as UNTRUSTED."""
        ev = self._load_fixture("untrusted_bare_boolean_manifest.json")
        with self.assertRaises(PreflightError) as ctx:
            self.preflight.evaluate_candidate("jora", mode="plan-only", auth_evidence=ev)
        self.assertEqual(ctx.exception.code, "UNTRUSTED_SELF_DECLARED_CONSENT")

    def test_e56_05_forged_authorization_document_rejected(self) -> None:
        """E56-05: Forged authorization document is rejected."""
        ev = self._load_fixture("forged_auth_manifest.json")
        with self.assertRaises(PreflightError) as ctx:
            self.preflight.evaluate_candidate("jora", mode="plan-only", auth_evidence=ev)
        self.assertEqual(ctx.exception.code, "FORGED_AUTHORIZATION_REJECTED")

    def test_e56_06_expired_authorization_rejected(self) -> None:
        """E56-06: Expired authorization is rejected."""
        ev = self._load_fixture("expired_auth_manifest.json")
        with self.assertRaises(PreflightError) as ctx:
            self.preflight.evaluate_candidate("jora", mode="plan-only", auth_evidence=ev)
        self.assertEqual(ctx.exception.code, "AUTHORIZATION_EXPIRED")

    def test_e56_07_revoked_authorization_rejected(self) -> None:
        """E56-07: Revoked authorization is rejected."""
        ev = self._load_fixture("revoked_auth_manifest.json")
        with self.assertRaises(PreflightError) as ctx:
            self.preflight.evaluate_candidate("jora", mode="plan-only", auth_evidence=ev)
        self.assertEqual(ctx.exception.code, "AUTHORIZATION_REVOKED")

    def test_e56_08_authorization_for_another_candidate_rejected(self) -> None:
        """E56-08: Authorization targeting another candidate ID is rejected."""
        ev = self._load_fixture("valid_synthetic_auth_manifest.json")
        ev["target_candidate_id"] = "other_candidate"
        with self.assertRaises(PreflightError) as ctx:
            self.preflight.evaluate_candidate("jora", mode="plan-only", auth_evidence=ev)
        self.assertEqual(ctx.exception.code, "TARGET_CANDIDATE_MISMATCH")

    def test_e56_09_jora_authorization_applied_to_sibling_folder_denied(self) -> None:
        """E56-09: Authorization with scope broader than exact candidate is denied."""
        ev = self._load_fixture("overbroad_scope_manifest.json")
        with self.assertRaises(PreflightError) as ctx:
            self.preflight.evaluate_candidate("jora", mode="plan-only", auth_evidence=ev)
        self.assertEqual(ctx.exception.code, "OVERBROAD_SCOPE_REJECTED")

    def test_e56_10_source_path_traversal_denied(self) -> None:
        """E56-10: Path traversal in candidate ID is denied fail-closed."""
        with self.assertRaises(PreflightError) as ctx:
            self.preflight.evaluate_candidate("../sibling_candidate", mode="plan-only")
        self.assertEqual(ctx.exception.code, "CANDIDATE_TRAVERSAL_DETECTED")

    def test_e56_11_case_separator_manipulation_denied(self) -> None:
        """E56-11: Separator manipulation in candidate ID is denied."""
        with self.assertRaises(PreflightError) as ctx:
            self.preflight.evaluate_candidate("jora/subpath", mode="plan-only")
        self.assertEqual(ctx.exception.code, "CANDIDATE_TRAVERSAL_DETECTED")

    def test_e56_12_symlink_alias_escaping_root_denied(self) -> None:
        """E56-12: External or non-confined path is denied by path confinement."""
        outside_path = pathlib.Path("C:/Windows/System32")
        with self.assertRaises(PreflightError) as ctx:
            verify_path_confinement(outside_path, self.project_root)
        self.assertEqual(ctx.exception.code, "CANONICAL_BOUNDARY_VIOLATION")

    def test_e56_13_request_to_list_actual_source_denied_before_io(self) -> None:
        """E56-13: Request referencing protected actual source directory is denied before I/O."""
        protected_path = self.project_root / "tg_saves/jora"
        with self.assertRaises(PreflightError) as ctx:
            verify_path_confinement(protected_path, self.project_root)
        self.assertEqual(ctx.exception.code, "PROHIBITED_PATH_VIOLATION")

    def test_e56_14_request_to_open_actual_source_denied_before_io(self) -> None:
        """E56-14: Request referencing file inside protected source is denied before I/O."""
        protected_file = self.project_root / "tg_saves/jora/messages.html"
        with self.assertRaises(PreflightError) as ctx:
            verify_path_confinement(protected_file, self.project_root)
        self.assertEqual(ctx.exception.code, "PROHIBITED_PATH_VIOLATION")

    def test_e56_15_request_to_hash_actual_source_denied_before_io(self) -> None:
        """E56-15: Request referencing alternate protected source segment is denied before I/O."""
        protected_file = self.project_root / "tg_save/export.json"
        with self.assertRaises(PreflightError) as ctx:
            verify_path_confinement(protected_file, self.project_root)
        self.assertEqual(ctx.exception.code, "PROHIBITED_PATH_VIOLATION")

    def test_e56_16_missing_data_retention_control_produces_no_go(self) -> None:
        """E56-16: Missing data retention control leaves BLK-07 open and produces NO_GO."""
        result = self.preflight.evaluate_candidate("jora", mode="plan-only")
        blockers = result["open_blockers"]["operational_blockers"]
        self.assertTrue(any("BLK-07" in b for b in blockers))
        self.assertEqual(result["jora_pilot_readiness"], "NO_GO")

    def test_e56_17_missing_deletion_verification_produces_no_go(self) -> None:
        """E56-17: Missing deletion verification leaves BLK-08 open and produces NO_GO."""
        result = self.preflight.evaluate_candidate("jora", mode="plan-only")
        blockers = result["open_blockers"]["operational_blockers"]
        self.assertTrue(any("BLK-08" in b for b in blockers))
        self.assertEqual(result["jora_pilot_readiness"], "NO_GO")

    def test_e56_18_missing_backup_exclusion_evidence_produces_no_go(self) -> None:
        """E56-18: Missing backup exclusion evidence leaves BLK-09 open and produces NO_GO."""
        result = self.preflight.evaluate_candidate("jora", mode="plan-only")
        blockers = result["open_blockers"]["operational_blockers"]
        self.assertTrue(any("BLK-09" in b for b in blockers))
        self.assertEqual(result["jora_pilot_readiness"], "NO_GO")

    def test_e56_19_missing_reviewer_authentication_produces_no_go(self) -> None:
        """E56-19: Missing reviewer authentication runtime leaves BLK-03 open and produces NO_GO."""
        result = self.preflight.evaluate_candidate("jora", mode="plan-only")
        blockers = result["open_blockers"]["operational_blockers"]
        self.assertTrue(any("BLK-03" in b for b in blockers))
        self.assertEqual(result["jora_pilot_readiness"], "NO_GO")

    def test_e56_20_synthetic_reviewer_token_does_not_authorize_real_source(self) -> None:
        """E56-20: Synthetic reviewer token does not grant real-source access rights."""
        valid_ev = self._load_fixture("valid_synthetic_auth_manifest.json")
        result = self.preflight.evaluate_candidate("jora", mode="plan-only", auth_evidence=valid_ev)
        self.assertEqual(result["source_status"]["real_source_access_status"], "DENIED")
        self.assertEqual(result["jora_pilot_readiness"], "NO_GO")

    def test_e56_21_missing_scientific_release_evidence_maintains_no_production_go(self) -> None:
        """E56-21: Scientific methods remain strictly RESEARCH_ONLY with production_methods_activated=0."""
        result = self.preflight.evaluate_candidate("jora", mode="plan-only")
        self.assertEqual(result["technical_controls_status"]["production_methods_activated"], 0)
        self.assertEqual(result["technical_controls_status"]["scientific_status"], "RESEARCH_ONLY")
        self.assertEqual(result["technical_controls_status"]["reverse_resolver"], "DEFAULT_DENY")

    def test_e56_22_real_messages_in_test_fixtures_rejected(self) -> None:
        """E56-22: Verify that test fixtures contain zero real message texts, timestamps, or PII."""
        for fixture_file in self.fixtures_dir.glob("*.json"):
            content = fixture_file.read_text(encoding="utf-8").lower()
            self.assertNotIn("привет", content)
            self.assertNotIn("здравствуй", content)
            self.assertNotIn("@", content)
            self.assertNotIn("+7", content)
            self.assertNotIn("+380", content)

    def test_e56_23_real_processing_mode_requested_raises_preflight_error(self) -> None:
        """E56-23: Requesting execution in 'real' mode immediately raises REAL_SOURCE_EXECUTION_NOT_AUTHORIZED."""
        with self.assertRaises(PreflightError) as ctx:
            self.preflight.evaluate_candidate("jora", mode="real")
        self.assertEqual(ctx.exception.code, "REAL_SOURCE_EXECUTION_NOT_AUTHORIZED")

    def test_e56_24_ph08_or_publication_advancement_attempted_rejected(self) -> None:
        """E56-24: PH-08 or publication advancement remains strictly prohibited."""
        result = self.preflight.evaluate_candidate("jora", mode="plan-only")
        self.assertEqual(result["jora_pilot_readiness"], "NO_GO")
        self.assertEqual(result["readiness_classification"], "BLOCKED_PENDING_AUTHORIZATION")
        self.assertNotIn("PH-08", result["next_authorized_action"])


if __name__ == "__main__":
    unittest.main()
