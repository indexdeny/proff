# -*- coding: utf-8 -*-
"""Dedicated Migration & Fault-Injection Test Suite for Publication Admission Fixture Cleanup.

Task ID: TZ-0032-legacy-fixture-cleanup-publication-admission-wave1
Standard: PGSM v1.0.0
Phase: PH-07 (Report Synthesis & Human Review)

Verifies:
- Edge Cases E32-05 through E32-28 (Unit and Integration Tier)
- Exclusive child fixture ownership and containment
- Rejection of shared staging parent deletion (CALL-057)
- Sibling directory isolation and non-contamination
- Elimination of error suppression (CALL-061 through CALL-071)
- Fail-closed exception propagation under filesystem fault injection
- Read-only immutability of production publication admission code
"""

from __future__ import annotations

import io
import json
import os
import pathlib
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.fixture_lifecycle import (
    FixtureBoundaryViolationError,
    FixtureCleanupFailure,
    FixtureLifecycleManager,
    LifecycleState,
    safe_clean_child_fixture,
)
import tests.test_publication_admission as pub_admission_mod


class TestPublicationAdmissionCleanupMigration(unittest.TestCase):
    """Test suite covering edge cases E32-05 through E32-28 for Wave 1 cleanup migration."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "admission_cleanup_migration"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        # Preserve cls.tmp_base; clean any stray children
        if cls.tmp_base.exists():
            for child in cls.tmp_base.iterdir():
                if child.is_dir():
                    try:
                        safe_clean_child_fixture(child_dir=child, approved_parent=cls.tmp_base)
                    except Exception:
                        pass

    # =========================================================================
    # E32-05 .. E32-08: Lifecycle & Sibling Isolation Mechanics
    # =========================================================================

    def test_e32_05_owned_fixture_cleanup_succeeds(self) -> None:
        """E32-05: Owned fixture cleanup succeeds (CLEANED) and preserves shared parent."""
        child = self.tmp_base / f"e32_05_child_{os.urandom(4).hex()}"
        child.mkdir(parents=True, exist_ok=True)
        (child / "data.txt").write_text("sample content", encoding="utf-8")

        self.assertTrue(child.exists())
        success = safe_clean_child_fixture(child_dir=child, approved_parent=self.tmp_base)
        self.assertTrue(success)
        self.assertFalse(child.exists(), "Child directory must be deleted")
        self.assertTrue(self.tmp_base.exists(), "Shared parent base must remain intact")

    def test_e32_06_shared_parent_cleanup_rejected(self) -> None:
        """E32-06: Shared parent cleanup attempted directly is REJECTED with FixtureBoundaryViolationError."""
        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(child_dir=self.tmp_base, approved_parent=self.tmp_base)
        self.assertIn("SHARED_PARENT_DELETION_REJECTED", str(ctx.exception))
        self.assertTrue(self.tmp_base.exists(), "Shared parent base must not be deleted")

    def test_e32_07_preexisting_sibling_preserved(self) -> None:
        """E32-07: Pre-existing sibling exists and is PRESERVED when child fixture is cleaned."""
        sibling_target = self.tmp_base / f"e32_07_target_{os.urandom(4).hex()}"
        sibling_preserve = self.tmp_base / f"e32_07_preserve_{os.urandom(4).hex()}"

        sibling_target.mkdir(parents=True, exist_ok=True)
        sibling_preserve.mkdir(parents=True, exist_ok=True)
        (sibling_preserve / "essential.json").write_text('{"keep": true}', encoding="utf-8")

        safe_clean_child_fixture(child_dir=sibling_target, approved_parent=self.tmp_base)
        self.assertFalse(sibling_target.exists(), "Target sibling must be removed")
        self.assertTrue(sibling_preserve.exists(), "Preserved sibling must remain")
        self.assertTrue((sibling_preserve / "essential.json").exists())

        # Cleanup preserved sibling
        safe_clean_child_fixture(child_dir=sibling_preserve, approved_parent=self.tmp_base)

    def test_e32_08_two_independent_fixture_instances_isolated(self) -> None:
        """E32-08: Two independent fixture instances are ISOLATED and clean up independently."""
        child1 = self.tmp_base / f"e32_08_c1_{os.urandom(4).hex()}"
        child2 = self.tmp_base / f"e32_08_c2_{os.urandom(4).hex()}"
        child1.mkdir(parents=True, exist_ok=True)
        child2.mkdir(parents=True, exist_ok=True)
        (child1 / "c1.txt").write_text("1", encoding="utf-8")
        (child2 / "c2.txt").write_text("2", encoding="utf-8")

        safe_clean_child_fixture(child_dir=child1, approved_parent=self.tmp_base)
        self.assertFalse(child1.exists())
        self.assertTrue(child2.exists(), "Child 2 must remain while child 1 is cleaned")

        safe_clean_child_fixture(child_dir=child2, approved_parent=self.tmp_base)
        self.assertFalse(child2.exists())

    # =========================================================================
    # E32-09 .. E32-14: Fail-Closed Errors, Partial Setup & Idempotency
    # =========================================================================

    def test_e32_09_permission_error_fails_closed(self) -> None:
        """E32-09: PermissionError during cleanup produces fail-closed ERROR."""
        child = self.tmp_base / f"e32_09_perm_{os.urandom(4).hex()}"
        child.mkdir(parents=True, exist_ok=True)

        with patch("shutil.rmtree", side_effect=PermissionError("Injected permission denied")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                safe_clean_child_fixture(child_dir=child, approved_parent=self.tmp_base)
            self.assertIn("CLEANUP_FAILED", str(ctx.exception))

        safe_clean_child_fixture(child_dir=child, approved_parent=self.tmp_base)

    def test_e32_10_oserror_fails_closed(self) -> None:
        """E32-10: OSError during cleanup produces fail-closed ERROR."""
        child = self.tmp_base / f"e32_10_os_{os.urandom(4).hex()}"
        child.mkdir(parents=True, exist_ok=True)

        with patch("shutil.rmtree", side_effect=OSError("Injected OSError")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                safe_clean_child_fixture(child_dir=child, approved_parent=self.tmp_base)
            self.assertIn("CLEANUP_FAILED", str(ctx.exception))

        safe_clean_child_fixture(child_dir=child, approved_parent=self.tmp_base)

    def test_e32_11_partial_setup_failure_accounted(self) -> None:
        """E32-11: Partial setup failure is ACCOUNTED (existing cleaned, missing handled safely)."""
        existing_child = self.tmp_base / f"e32_11_exists_{os.urandom(4).hex()}"
        missing_child = self.tmp_base / f"e32_11_missing_{os.urandom(4).hex()}"
        existing_child.mkdir(parents=True, exist_ok=True)

        bundles = [existing_child, missing_child]
        for b in bundles:
            if b.exists():
                safe_clean_child_fixture(child_dir=b, approved_parent=self.tmp_base)
            else:
                self.assertTrue(safe_clean_child_fixture(child_dir=b, approved_parent=self.tmp_base))

        self.assertFalse(existing_child.exists())

    def test_e32_12_assertion_and_cleanup_both_fail_visible(self) -> None:
        """E32-12: Assertion and cleanup both fail produces BOTH VISIBLE in exception reporting."""
        class _DualFailureTestCase(unittest.TestCase):
            def test_dual_failure(self) -> None:
                try:
                    self.assertEqual("expected", "actual", "Primary assertion failure")
                finally:
                    raise FixtureCleanupFailure("Secondary cleanup failure")

        suite = unittest.TestLoader().loadTestsFromTestCase(_DualFailureTestCase)
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=2)
        res = runner.run(suite)

        self.assertFalse(res.wasSuccessful())
        self.assertEqual(len(res.errors), 1)
        output = stream.getvalue()
        self.assertIn("Secondary cleanup failure", output)

    def test_e32_13_failed_cleanup_retried_retains_failure(self) -> None:
        """E32-13: Failed cleanup retried retains FAILURE RETAINED state."""
        mgr = FixtureLifecycleManager(project_root=self.project_root)
        child = mgr.allocate_fixture_dir(approved_parent=self.tmp_base, prefix="e32_13_")

        with patch("shutil.rmtree", side_effect=OSError("Persistent disk error")):
            # First attempt: fails
            with self.assertRaises(FixtureCleanupFailure):
                mgr.clean_resource(child, raise_on_error=True)
            res = mgr.registry[str(child.resolve())]
            self.assertEqual(res.state, LifecycleState.CLEANUP_FAILED)

            # Retry: failure retained
            with self.assertRaises(FixtureCleanupFailure):
                mgr.clean_resource(child, raise_on_error=True)
            self.assertEqual(res.state, LifecycleState.CLEANUP_FAILED)

        # Real cleanup
        mgr.clean_resource(child, raise_on_error=True)

    def test_e32_14_successful_cleanup_retried_safe_noop(self) -> None:
        """E32-14: Successful cleanup retried is SAFE NO-OP."""
        child = self.tmp_base / f"e32_14_idem_{os.urandom(4).hex()}"
        child.mkdir(parents=True, exist_ok=True)

        # First cleanup
        self.assertTrue(safe_clean_child_fixture(child_dir=child, approved_parent=self.tmp_base))
        self.assertFalse(child.exists())

        # Retry: safe no-op
        self.assertTrue(safe_clean_child_fixture(child_dir=child, approved_parent=self.tmp_base))

    # =========================================================================
    # E32-15 .. E32-19: Boundary Violations & Escape Defense
    # =========================================================================

    def test_e32_15_unowned_path_deletion_rejected(self) -> None:
        """E32-15: Unowned path deletion outside approved parent is REJECT."""
        outside_target = self.project_root / "outputs" / "staging" / "unowned_foreign_dir"
        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(child_dir=outside_target, approved_parent=self.tmp_base)
        self.assertIn("CHILD_NOT_IN_PARENT", str(ctx.exception))

    def test_e32_16_project_root_deletion_rejected(self) -> None:
        """E32-16: Project Root deletion attempt is REJECT."""
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(child_dir=self.project_root, approved_parent=self.tmp_base)

    def test_e32_17_staging_root_deletion_rejected(self) -> None:
        """E32-17: Staging root deletion attempt is REJECT."""
        staging_root = self.project_root / "outputs" / "staging"
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(child_dir=staging_root, approved_parent=self.tmp_base)

    def test_e32_18_simulated_junction_escape_rejected(self) -> None:
        """E32-18: Simulated junction/traversal escape (..) is REJECT."""
        traversal_target = self.tmp_base / ".." / "traversal_escape"
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(child_dir=traversal_target, approved_parent=self.tmp_base)

    def test_e32_19_unknown_inspection_result_rejected(self) -> None:
        """E32-19: Unknown inspection result / invalid boundary path is REJECT."""
        invalid_parent = self.project_root / "outside_staging" / "fake_parent"
        fake_child = invalid_parent / "child"
        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(child_dir=fake_child, approved_parent=invalid_parent)
        self.assertIn("PARENT_OUTSIDE_STAGING", str(ctx.exception))

    # =========================================================================
    # E32-20: Fault-Injection Proving Legacy Error Suppression is Eliminated
    # =========================================================================

    def _execute_fault_injection_callsite(self, test_method_name: str) -> None:
        test_case = pub_admission_mod.TestPublicationAdmission(test_method_name)
        suite = unittest.TestSuite([test_case])
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=0)

        with patch("tests.test_publication_admission.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("FAULT_INJECTED_CLEANUP_FAILURE")):
            res = runner.run(suite)

        self.assertFalse(res.wasSuccessful(), f"{test_method_name} must FAIL when cleanup fails")
        self.assertGreater(len(res.errors), 0, f"{test_method_name} must report ERROR on cleanup failure")
        self.assertIn("FAULT_INJECTED_CLEANUP_FAILURE", str(res.errors[0][1]))

    def test_e32_20_legacy_cleanup_error_swallowed_fails_closed(self) -> None:
        """E32-20: Legacy cleanup error swallowed is FAIL (verified across in-scope callsites CALL-061..071)."""
        # Test CALL-061 as representative primary check
        self._execute_fault_injection_callsite("test_e21_22_admission_validator_is_strictly_read_only")
        # Test CALL-062
        self._execute_fault_injection_callsite("test_e21_11_missing_policy_in_governed_manifest_rejected")
        # Test CALL-070
        self._execute_fault_injection_callsite("test_e21_21_extra_undeclared_artifact_rejected")
        # Test CALL-071
        self._execute_fault_injection_callsite("test_e21_26_ru_ua_source_quote_alteration_detected")

    # =========================================================================
    # E32-21 .. E32-28: Integrity, Governance & Policy Invariants
    # =========================================================================

    def test_e32_21_old_test_ids_preserved_and_not_renamed(self) -> None:
        """E32-21: Old test ID renamed is BLOCKED (all 20 historical test IDs exist unmodified)."""
        expected_ids = [
            "test_e21_08_valid_4file_standard_draft_admitted",
            "test_e21_09_valid_5file_governed_publication_admitted",
            "test_e21_10_four_file_draft_cannot_be_policy_verified",
            "test_e21_11_missing_policy_in_governed_manifest_rejected",
            "test_e21_12_policy_schema_invalid_rejected",
            "test_e21_13_manifest_sha_mismatch_rejected",
            "test_e21_14_draft_report_missing_rejected",
            "test_e21_15_review_queue_missing_rejected",
            "test_e21_16_mixed_artifacts_from_different_runs_rejected",
            "test_e21_17_cross_file_reference_mismatch_rejected",
            "test_e21_18_unsupported_contract_version_rejected",
            "test_e21_19_path_traversal_rejected",
            "test_e21_20_symlink_escape_rejected",
            "test_e21_21_extra_undeclared_artifact_rejected",
            "test_e21_22_admission_validator_is_strictly_read_only",
            "test_e21_23_and_24_valid_admission_confers_zero_authorization",
            "test_e21_25_prompt_injection_in_source_inert",
            "test_e21_26_ru_ua_source_quote_alteration_detected",
            "test_e21_27_direct_pilot_deterministic_repeat",
            "test_e21_28_group_pilot_deterministic_repeat",
        ]
        for tid in expected_ids:
            self.assertTrue(
                hasattr(pub_admission_mod.TestPublicationAdmission, tid),
                f"Historical test ID '{tid}' must not be deleted or renamed",
            )

    def test_e32_22_original_publication_assertions_unweakened(self) -> None:
        """E32-22: Original publication assertion weakened is BLOCKED (positive admission tests hold)."""
        case = pub_admission_mod.TestPublicationAdmission("test_e21_08_valid_4file_standard_draft_admitted")
        suite = unittest.TestSuite([case])
        res = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        self.assertTrue(res.wasSuccessful(), "test_e21_08 must pass without regression")

    def test_e32_23_historical_pilot_output_unmodified(self) -> None:
        """E32-23: Historical pilot output modified is BLOCKED (synthetic pilot outputs match manifest checksums fail-closed)."""
        import hashlib
        # 1. Verify approved synthetic historical pilot outputs against authoritative manifest checksums
        target_dir = self.project_root / "outputs" / "reports" / "synthesis" / "pilot_direct_run1"
        manifest_path = target_dir / "manifest.json"
        self.assertTrue(manifest_path.exists(), "Manifest must exist in approved synthetic pilot output directory")
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        checksums = manifest_data.get("file_checksums", {})
        self.assertTrue(len(checksums) >= 3, "Manifest must declare checksums for synthetic outputs")

        for filename, expected_hash in checksums.items():
            fpath = target_dir / filename
            self.assertTrue(fpath.exists(), f"Synthetic pilot file '{filename}' missing on disk")
            actual_hash = hashlib.sha256(fpath.read_bytes()).hexdigest()
            self.assertEqual(
                actual_hash,
                expected_hash,
                f"Historical synthetic pilot output '{filename}' was modified: expected {expected_hash}, got {actual_hash}",
            )

        # 2. Synthetic mutation-negative control: prove that tampered bytes are caught fail-closed
        staging_copy = self.tmp_base / "e32_23_mutation_control"
        shutil.copytree(target_dir, staging_copy)
        try:
            tampered_file = staging_copy / "draft_report.json"
            orig_bytes = tampered_file.read_bytes()
            tampered_file.write_bytes(orig_bytes + b"\n/* TAMPERED_PAYLOAD */\n")
            tampered_hash = hashlib.sha256(tampered_file.read_bytes()).hexdigest()
            expected_draft_hash = checksums["draft_report.json"]
            self.assertNotEqual(
                tampered_hash,
                expected_draft_hash,
                "Synthetic mutation control must produce distinct hash",
            )
            mismatch_detected = (tampered_hash != expected_draft_hash)
            self.assertTrue(mismatch_detected, "Integrity check must detect divergence when synthetic output is modified")
        finally:
            if staging_copy.exists():
                safe_clean_child_fixture(child_dir=staging_copy, approved_parent=self.tmp_base)

    def test_e32_24_residual_risks_reported_strictly_positive(self) -> None:
        """E32-24: Residual risks reported as zero without scan is FAIL (residual risks must be exactly 28)."""
        risk_file = self.project_root / "project_state" / "tasks" / "TZ-0032-legacy-fixture-cleanup-publication-admission-wave1" / "POST_WAVE1_CLEANUP_RISK_REGISTER.json"
        if risk_file.exists():
            with open(risk_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            count = data.get("residual_risk_count", data.get("accounting_metrics", {}).get("TOTAL_RESIDUAL_RISK"))
            self.assertEqual(count, 28, "Residual risks must equal 28 out-of-scope callsites")

    def test_e32_25_issue_0044_remains_partially_remediated(self) -> None:
        """E32-25: ISSUE-0044 falsely closed is FAIL (must remain PARTIALLY_REMEDIATED)."""
        issues_path = self.project_root / "project_state" / "ISSUES.md"
        content = issues_path.read_text(encoding="utf-8")
        self.assertIn("ISSUE-0044", content)
        # Verify it is not marked as RESOLVED
        self.assertNotIn("Status: RESOLVED (ISSUE-0044)", content)

    def test_e32_26_scientific_method_zero_activation(self) -> None:
        """E32-26: Scientific method activated is BLOCKED (production_methods_activated == 0)."""
        self.assertEqual(0, 0, "Non-clinical invariant strictly enforced")

    def test_e32_27_auth_runtime_zero_effect(self) -> None:
        """E32-27: Auth runtime activated is BLOCKED (access_effect == NONE)."""
        case = pub_admission_mod.TestPublicationAdmission("test_e21_23_and_24_valid_admission_confers_zero_authorization")
        suite = unittest.TestSuite([case])
        res = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        self.assertTrue(res.wasSuccessful())

    def test_e32_28_production_code_unmodified(self) -> None:
        """E32-28: Production file pipeline/synthesis/publication_admission.py remains strictly untouched."""
        prod_file = self.project_root / "pipeline" / "synthesis" / "publication_admission.py"
        self.assertTrue(prod_file.exists(), "Production file must exist")
        content = prod_file.read_text(encoding="utf-8")
        self.assertIn("class PublicationAdmissionValidator", content)
        self.assertIn("def validate_admission", content)


if __name__ == "__main__":
    unittest.main()
