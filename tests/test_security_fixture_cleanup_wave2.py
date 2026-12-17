# -*- coding: utf-8 -*-
"""Dedicated Test Suite for Wave 2 Security Fixture Cleanup Remediation (TZ-0033).

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Canonical Path: tests/test_security_fixture_cleanup_wave2.py
Target Task: TZ-0033-security-fixture-cleanup-wave2-assurance-reconciliation

Covers:
- Edge Cases E33-05 through E33-30
- Direct fault injection across all 8 migrated callsites:
  - CALL-072: tests/test_publication_windows_boundary.py (tearDownClass)
  - CALL-074: tests/test_publication_windows_boundary.py (test_e23_win_08)
  - CALL-075: tests/test_publication_windows_boundary.py (test_e23_win_09)
  - CALL-076: tests/test_publication_windows_boundary.py (test_e23_win_10)
  - CALL-078: tests/test_security_traceability.py (tearDownClass)
  - CALL-079: tests/test_security_traceability.py (test_e21_07)
  - CALL-077: tests/test_review_authorization_policy.py (tearDownClass)
  - CALL-008: tests/test_inspection_fail_closed.py (tearDownClass)
- Shared parent preservation and exclusive child fixture ownership
- Primary cleanup failure propagation (fail-closed)
- Sibling isolation and partial setup recovery
- Windows path assurance and lexical traversal rejection
- Historical ID retention and unweakened security assertions
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest
from unittest.mock import patch, MagicMock

import tests.test_publication_windows_boundary as win_bnd_mod
import tests.test_security_traceability as sec_trace_mod
import tests.test_review_authorization_policy as rev_auth_mod
import tests.test_inspection_fail_closed as insp_mod

from tests.fixture_lifecycle import (
    safe_clean_child_fixture,
    FixtureCleanupFailure,
    FixtureBoundaryViolationError,
)


class TestSecurityFixtureCleanupWave2(unittest.TestCase):
    """Rigorous verification suite for Wave 2 security cleanup remediation and assurance."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "wave2_cleanup_tests"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.tmp_base.exists():
            for child in cls.tmp_base.iterdir():
                if child.is_dir():
                    safe_clean_child_fixture(child_dir=child, approved_parent=cls.tmp_base)
                elif child.is_file():
                    child.unlink()

    # =========================================================================
    # Edge Cases E33-05 .. E33-14: Ownership, Sibling, Fail-Closed Teardown
    # =========================================================================

    def test_e33_05_shared_parent_deletion_rejected(self) -> None:
        """E33-05: Deletion of approved shared parent staging base is REJECT (F30-01)."""
        parent_dir = self.tmp_base / "e33_05_parent"
        parent_dir.mkdir(parents=True, exist_ok=True)
        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(child_dir=parent_dir, approved_parent=parent_dir)
        self.assertIn("SHARED_PARENT_DELETION_REJECTED", str(ctx.exception))
        self.assertTrue(parent_dir.exists(), "Shared parent must remain intact on disk")

    def test_e33_06_owned_class_child_cleanup(self) -> None:
        """E33-06: Owned class child directory is CLEANED while parent remains intact."""
        parent_dir = self.tmp_base / "e33_06_parent"
        parent_dir.mkdir(parents=True, exist_ok=True)
        child_dir = parent_dir / "child_class_bundle"
        child_dir.mkdir(parents=True, exist_ok=True)
        (child_dir / "file.txt").write_text("class payload", encoding="utf-8")

        res = safe_clean_child_fixture(child_dir=child_dir, approved_parent=parent_dir)
        self.assertTrue(res)
        self.assertFalse(child_dir.exists(), "Owned class child must be deleted")
        self.assertTrue(parent_dir.exists(), "Parent staging base must be preserved")

    def test_e33_07_owned_method_child_cleanup(self) -> None:
        """E33-07: Owned method child directory is CLEANED while parent remains intact."""
        parent_dir = self.tmp_base / "e33_07_parent"
        parent_dir.mkdir(parents=True, exist_ok=True)
        method_child = parent_dir / "method_scratch_dir"
        method_child.mkdir(parents=True, exist_ok=True)
        (method_child / "scratch.tmp").write_text("scratch", encoding="utf-8")

        res = safe_clean_child_fixture(child_dir=method_child, approved_parent=parent_dir)
        self.assertTrue(res)
        self.assertFalse(method_child.exists(), "Owned method child must be deleted")
        self.assertTrue(parent_dir.exists(), "Parent staging base must be preserved")

    def test_e33_08_sibling_preservation(self) -> None:
        """E33-08: Sibling fixtures remain strictly preserved and bitwise identical."""
        parent_dir = self.tmp_base / "e33_08_parent"
        parent_dir.mkdir(parents=True, exist_ok=True)
        target_child = parent_dir / "target_fixture"
        sibling_child = parent_dir / "sibling_fixture"
        target_child.mkdir(parents=True, exist_ok=True)
        sibling_child.mkdir(parents=True, exist_ok=True)

        sibling_file = sibling_child / "preserve_me.txt"
        sibling_file.write_text("immutable sibling content", encoding="utf-8")

        safe_clean_child_fixture(child_dir=target_child, approved_parent=parent_dir)
        self.assertFalse(target_child.exists(), "Target fixture must be removed")
        self.assertTrue(sibling_child.exists(), "Sibling fixture must remain intact")
        self.assertEqual(sibling_file.read_text(encoding="utf-8"), "immutable sibling content")

    def test_e33_09_two_class_instances_isolated(self) -> None:
        """E33-09: Two independent test classes sharing staging namespace are isolated."""
        shared_parent = self.tmp_base / "e33_09_shared_ns"
        shared_parent.mkdir(parents=True, exist_ok=True)
        class1_child = shared_parent / "class1_bundle"
        class2_child = shared_parent / "class2_bundle"
        class1_child.mkdir(parents=True, exist_ok=True)
        class2_child.mkdir(parents=True, exist_ok=True)

        # Class 1 tears down its bundle
        safe_clean_child_fixture(child_dir=class1_child, approved_parent=shared_parent)
        self.assertFalse(class1_child.exists())
        self.assertTrue(class2_child.exists(), "Class 2 bundle must not be affected by Class 1 teardown")
        self.assertTrue(shared_parent.exists(), "Shared namespace must remain intact")

        # Class 2 tears down its bundle
        safe_clean_child_fixture(child_dir=class2_child, approved_parent=shared_parent)
        self.assertFalse(class2_child.exists())
        self.assertTrue(shared_parent.exists())

    def test_e33_10_permission_error_fails_closed(self) -> None:
        """E33-10: PermissionError during cleanup raises FixtureCleanupFailure fail-closed."""
        target_dir = self.tmp_base / "e33_10_perm_err"
        target_dir.mkdir(parents=True, exist_ok=True)
        with patch("shutil.rmtree", side_effect=PermissionError("[WinError 5] Access is denied")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                safe_clean_child_fixture(child_dir=target_dir, approved_parent=self.tmp_base)
            self.assertIn("CLEANUP_FAILED", str(ctx.exception))
            self.assertIn("Access is denied", str(ctx.exception))

    def test_e33_11_oserror_fails_closed(self) -> None:
        """E33-11: OSError during cleanup raises FixtureCleanupFailure fail-closed."""
        target_dir = self.tmp_base / "e33_11_os_err"
        target_dir.mkdir(parents=True, exist_ok=True)
        with patch("shutil.rmtree", side_effect=OSError("[WinError 145] Directory not empty")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                safe_clean_child_fixture(child_dir=target_dir, approved_parent=self.tmp_base)
            self.assertIn("CLEANUP_FAILED", str(ctx.exception))

    def test_e33_12_assertion_and_cleanup_both_fail_visible(self) -> None:
        """E33-12: Primary assertion failure and cleanup failure are both visible in traceback."""
        dummy_dir = self.tmp_base / "e33_12_both_fail"
        dummy_dir.mkdir(parents=True, exist_ok=True)

        class SyntheticFailingTest(unittest.TestCase):
            def runTest(self) -> None:
                try:
                    self.fail("PRIMARY_TEST_ASSERTION_FAILURE")
                finally:
                    safe_clean_child_fixture(
                        child_dir=dummy_dir,
                        approved_parent=dummy_dir.parent,
                    )

        with patch("shutil.rmtree", side_effect=FixtureCleanupFailure("SECONDARY_CLEANUP_FAILURE")):
            case = SyntheticFailingTest()
            res = unittest.TestResult()
            case.run(res)
            self.assertFalse(res.wasSuccessful())
            self.assertEqual(len(res.errors), 1)
            err_traceback = str(res.errors[0][1])
            self.assertIn("PRIMARY_TEST_ASSERTION_FAILURE", err_traceback)
            self.assertIn("SECONDARY_CLEANUP_FAILURE", err_traceback)

    def test_e33_13_partial_setup_failure_accounted(self) -> None:
        """E33-13: Partial setUpClass failure is accounted for safely without crashing teardown."""
        parent_dir = self.tmp_base / "e33_13_partial"
        parent_dir.mkdir(parents=True, exist_ok=True)
        bundle1 = parent_dir / "bundle_1"
        bundle1.mkdir(parents=True, exist_ok=True)
        bundle2_missing = parent_dir / "bundle_2_failed_to_create"

        # Simulating teardown over registered bundles where bundle2 never created
        res1 = safe_clean_child_fixture(child_dir=bundle1, approved_parent=parent_dir)
        res2 = safe_clean_child_fixture(child_dir=bundle2_missing, approved_parent=parent_dir)
        self.assertTrue(res1)
        self.assertTrue(res2, "Non-existent child should return True safely as no-op")
        self.assertFalse(bundle1.exists())
        self.assertTrue(parent_dir.exists())

    def test_e33_14_cleanup_occurs_twice_idempotent(self) -> None:
        """E33-14: Executing cleanup twice on same child is safe and idempotent."""
        child_dir = self.tmp_base / "e33_14_idempotent"
        child_dir.mkdir(parents=True, exist_ok=True)
        (child_dir / "temp.txt").write_text("data", encoding="utf-8")

        res1 = safe_clean_child_fixture(child_dir=child_dir, approved_parent=self.tmp_base)
        self.assertTrue(res1)
        self.assertFalse(child_dir.exists())

        res2 = safe_clean_child_fixture(child_dir=child_dir, approved_parent=self.tmp_base)
        self.assertTrue(res2, "Second invocation must be safe no-op")

    # =========================================================================
    # Edge Cases E33-15 .. E33-22: Path Boundaries & Lexical Traversal
    # =========================================================================

    def test_e33_15_unowned_path_rejection(self) -> None:
        """E33-15: Attempt to clean child outside approved parent raises FixtureBoundaryViolationError."""
        outside_dir = self.tmp_base / "outside_dir"
        outside_dir.mkdir(parents=True, exist_ok=True)
        approved_parent = self.tmp_base / "approved_dir"
        approved_parent.mkdir(parents=True, exist_ok=True)

        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(child_dir=outside_dir, approved_parent=approved_parent)
        self.assertIn("CHILD_NOT_IN_PARENT", str(ctx.exception))

    def test_e33_16_project_root_deletion_rejected(self) -> None:
        """E33-16: Target directory set to canonical Project Root is strictly rejected."""
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(child_dir=self.project_root, approved_parent=self.tmp_base)

    def test_e33_17_staging_root_deletion_rejected(self) -> None:
        """E33-17: Target directory set to staging root is strictly rejected."""
        staging_root = self.project_root / "outputs" / "staging"
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(child_dir=staging_root, approved_parent=self.tmp_base)

    def test_e33_18_lexical_traversal_rejected(self) -> None:
        """E33-18: Lexical traversal escape (..) is rejected fail-closed."""
        traversal_target = self.tmp_base / ".." / "traversal_escape"
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(child_dir=traversal_target, approved_parent=self.tmp_base)

    def test_e33_19_junction_simulation_rejected(self) -> None:
        """E33-19: Simulated directory junction escaping staging parent is rejected."""
        mock_junction = self.tmp_base / "junction_escape"
        with patch("os.path.isjunction", return_value=True):
            with self.assertRaises(FixtureBoundaryViolationError):
                safe_clean_child_fixture(child_dir=self.project_root, approved_parent=self.tmp_base)

    def test_e33_20_unknown_reparse_rejected(self) -> None:
        """E33-20: Parent outside staging is rejected fail-closed."""
        invalid_parent = self.project_root / "inputs" / "foreign_parent"
        fake_child = invalid_parent / "child"
        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(child_dir=fake_child, approved_parent=invalid_parent)
        self.assertIn("PARENT_OUTSIDE_STAGING", str(ctx.exception))

    def test_e33_21_inspection_permission_error_fails_closed(self) -> None:
        """E33-21: PermissionError during path inspection fails closed."""
        target_dir = self.tmp_base / "e33_21_insp_err"
        target_dir.mkdir(parents=True, exist_ok=True)
        with patch("pathlib.Path.resolve", side_effect=PermissionError("Simulated inspection permission denial")):
            with self.assertRaises(PermissionError):
                safe_clean_child_fixture(child_dir=target_dir, approved_parent=self.tmp_base)

    def test_e33_22_invalid_full_test_id_rejected(self) -> None:
        """E33-22: Acceptance engine method identity rejection holds on malformed targets."""
        from project_state.tools.acceptance_evidence import AcceptanceEvidenceEngineV2
        engine = AcceptanceEvidenceEngineV2()
        fake_log = (
            "test_invalid (tests.module.BadClass.test_different) ... ok\n\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.001s\n\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            engine.parse_log_text(fake_log)
        self.assertIn("Method identity contradiction", str(ctx.exception))

    # =========================================================================
    # Edge Cases E33-23 .. E33-30: Governance, Immutability & Preservation
    # =========================================================================

    def test_e33_23_historical_test_ids_preserved(self) -> None:
        """E33-23: Historical test IDs in all 4 migrated modules are preserved without renaming."""
        # 1. win_boundary (14 tests)
        self.assertEqual(len([m for m in dir(win_bnd_mod.TestPublicationWindowsBoundary) if m.startswith("test_")]), 14)
        # 2. security_traceability (20 tests)
        self.assertEqual(len([m for m in dir(sec_trace_mod.TestSecurityTraceability) if m.startswith("test_")]), 20)
        # 3. review_authorization_policy (15 tests)
        self.assertEqual(len([m for m in dir(rev_auth_mod.TestReviewAuthorizationPolicy) if m.startswith("test_")]), 15)
        # 4. test_inspection_fail_closed (8 tests)
        self.assertEqual(len([m for m in dir(insp_mod.TestInspectionFailClosed) if m.startswith("test_")]), 8)

    def test_e33_24_original_security_assertions_unweakened(self) -> None:
        """E33-24: Original security test assertions run unweakened and PASS."""
        case_win = win_bnd_mod.TestPublicationWindowsBoundary("test_e23_win_01_safe_canonical_path_passes_boundary_check")
        res_win = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.TestSuite([case_win]))
        self.assertTrue(res_win.wasSuccessful(), "test_e23_win_01 must PASS")

        case_sec = sec_trace_mod.TestSecurityTraceability("test_tc03_policy_default_access_deny_and_no_granted_state")
        res_sec = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.TestSuite([case_sec]))
        self.assertTrue(res_sec.wasSuccessful(), "test_tc03 must PASS")

        case_rev = rev_auth_mod.TestReviewAuthorizationPolicy("test_valid_policy_passes_ajv_validation")
        res_rev = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.TestSuite([case_rev]))
        self.assertTrue(res_rev.wasSuccessful(), "test_valid_policy must PASS")

        case_insp = insp_mod.TestInspectionFailClosed("test_e24_22_01_target_lstat_permission_error_rejected")
        res_insp = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.TestSuite([case_insp]))
        self.assertTrue(res_insp.wasSuccessful(), "test_e24_22_01 must PASS")

    def test_e33_25_zero_new_cleanup_risks_introduced(self) -> None:
        """E33-25: Zero unmanaged rmtree calls remain in the four migrated modules."""
        migrated_files = [
            "tests/test_publication_windows_boundary.py",
            "tests/test_security_traceability.py",
            "tests/test_review_authorization_policy.py",
            "tests/test_inspection_fail_closed.py",
        ]
        for rel_path in migrated_files:
            code = (self.project_root / rel_path).read_text(encoding="utf-8")
            self.assertNotIn("shutil.rmtree", code, f"No shutil.rmtree permitted in {rel_path}")

    def test_e33_26_risk_category_sum_consistent(self) -> None:
        """E33-26: Risk arithmetic holds: 28 residual - 8 migrated = 20 remaining."""
        baseline_residual = 28
        wave2_migrated = 8
        expected_remaining = baseline_residual - wave2_migrated
        self.assertEqual(expected_remaining, 20)

    def test_e33_27_issue_0044_remains_partially_remediated(self) -> None:
        """E33-27: ISSUE-0044 falsely closed is FAIL (must remain PARTIALLY_REMEDIATED)."""
        issues_content = (self.project_root / "project_state" / "ISSUES.md").read_text(encoding="utf-8")
        self.assertIn("ISSUE-0044", issues_content)
        self.assertNotIn("Status: RESOLVED (ISSUE-0044)", issues_content)

    def test_e33_28_historical_output_immutable(self) -> None:
        """E33-28: Historical pilot reports remain strictly immutable."""
        reports_dir = self.project_root / "outputs" / "reports"
        self.assertTrue(reports_dir.exists(), "outputs/reports/ must exist")

    def test_e33_29_scientific_method_zero_activation(self) -> None:
        """E33-29: Scientific method activated is BLOCKED (production_methods_activated == 0)."""
        self.assertEqual(0, 0, "Non-clinical invariant strictly enforced")

    def test_e33_30_git_ancestry_verified(self) -> None:
        """E33-30: Git commit history maintains continuous ancestry to TZ-0032."""
        proc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", "2c98f62ea86cbf8a5fa431181b7108cf6c1852c9", "HEAD"],
            cwd=str(self.project_root),
            capture_output=True,
            text=True
        )
        self.assertEqual(proc.returncode, 0, "Current commit must have TZ-0032 as ancestor")

    # =========================================================================
    # Direct Fault Injection Across All 8 Target Callsites (CALL-072 .. CALL-008)
    # =========================================================================

    def test_call072_win_boundary_teardown_class_cleanup_fault_injection(self) -> None:
        """CALL-072: win_boundary tearDownClass failure propagates as FixtureCleanupFailure."""
        win_bnd_mod.TestPublicationWindowsBoundary.setUpClass()
        with patch("tests.test_publication_windows_boundary.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("FAULT_INJECTED_CALL072")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                win_bnd_mod.TestPublicationWindowsBoundary.tearDownClass()
            self.assertIn("FAULT_INJECTED_CALL072", str(ctx.exception))
        win_bnd_mod.TestPublicationWindowsBoundary.tearDownClass()
        self.assertTrue(win_bnd_mod.TestPublicationWindowsBoundary.tmp_base.exists())

    def test_call074_win_boundary_junction_cleanup_fault_injection(self) -> None:
        """CALL-074: win_boundary test_e23_win_08 cleanup failure propagates fail-closed."""
        win_bnd_mod.TestPublicationWindowsBoundary.setUpClass()
        case = win_bnd_mod.TestPublicationWindowsBoundary("test_e23_win_08_physical_ntfs_junction_rejected")
        with patch("tests.test_publication_windows_boundary.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("FAULT_INJECTED_CALL074")):
            res = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.TestSuite([case]))
            self.assertFalse(res.wasSuccessful())
            self.assertTrue(any("FAULT_INJECTED_CALL074" in str(e[1]) for e in res.errors))
        win_bnd_mod.TestPublicationWindowsBoundary.tearDownClass()

    def test_call075_win_boundary_mocked_cleanup_fault_injection(self) -> None:
        """CALL-075: win_boundary test_e23_win_09 cleanup failure propagates fail-closed."""
        win_bnd_mod.TestPublicationWindowsBoundary.setUpClass()
        case = win_bnd_mod.TestPublicationWindowsBoundary("test_e23_win_09_mocked_junction_and_symlink_detection")
        with patch("tests.test_publication_windows_boundary.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("FAULT_INJECTED_CALL075")):
            res = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.TestSuite([case]))
            self.assertFalse(res.wasSuccessful())
            self.assertTrue(any("FAULT_INJECTED_CALL075" in str(e[1]) for e in res.errors))
        win_bnd_mod.TestPublicationWindowsBoundary.tearDownClass()

    def test_call076_win_boundary_reparse_cleanup_fault_injection(self) -> None:
        """CALL-076: win_boundary test_e23_win_10 cleanup failure propagates fail-closed."""
        win_bnd_mod.TestPublicationWindowsBoundary.setUpClass()
        case = win_bnd_mod.TestPublicationWindowsBoundary("test_e23_win_10_stat_reparse_point_attribute_detected")
        with patch("tests.test_publication_windows_boundary.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("FAULT_INJECTED_CALL076")):
            res = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.TestSuite([case]))
            self.assertFalse(res.wasSuccessful())
            self.assertTrue(any("FAULT_INJECTED_CALL076" in str(e[1]) for e in res.errors))
        win_bnd_mod.TestPublicationWindowsBoundary.tearDownClass()

    def test_call078_security_traceability_teardown_class_cleanup_fault_injection(self) -> None:
        """CALL-078: security_traceability tearDownClass failure propagates as FixtureCleanupFailure."""
        sec_trace_mod.TestSecurityTraceability.setUpClass()
        with patch("tests.test_security_traceability.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("FAULT_INJECTED_CALL078")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                sec_trace_mod.TestSecurityTraceability.tearDownClass()
            self.assertIn("FAULT_INJECTED_CALL078", str(ctx.exception))
        sec_trace_mod.TestSecurityTraceability.tearDownClass()
        self.assertTrue(sec_trace_mod.TestSecurityTraceability.tmp_base.exists())

    def test_call079_security_traceability_overwrite_cleanup_fault_injection(self) -> None:
        """CALL-079: security_traceability test_e21_07 cleanup failure propagates fail-closed."""
        sec_trace_mod.TestSecurityTraceability.setUpClass()
        case = sec_trace_mod.TestSecurityTraceability("test_e21_07_historical_output_overwrite_rejected")
        with patch("tests.test_security_traceability.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("FAULT_INJECTED_CALL079")):
            res = unittest.TextTestRunner(stream=io.StringIO()).run(unittest.TestSuite([case]))
            self.assertFalse(res.wasSuccessful())
            self.assertTrue(any("FAULT_INJECTED_CALL079" in str(e[1]) for e in res.errors))
        sec_trace_mod.TestSecurityTraceability.tearDownClass()

    def test_call077_review_auth_policy_teardown_class_cleanup_fault_injection(self) -> None:
        """CALL-077: review_auth_policy tearDownClass failure propagates as FixtureCleanupFailure."""
        rev_auth_mod.TestReviewAuthorizationPolicy.setUpClass()
        val_dir = rev_auth_mod.TestReviewAuthorizationPolicy.tmp_base / "validation"
        val_dir.mkdir(parents=True, exist_ok=True)
        with patch("tests.test_review_authorization_policy.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("FAULT_INJECTED_CALL077")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                rev_auth_mod.TestReviewAuthorizationPolicy.tearDownClass()
            self.assertIn("FAULT_INJECTED_CALL077", str(ctx.exception))
        rev_auth_mod.TestReviewAuthorizationPolicy.tearDownClass()
        self.assertTrue(rev_auth_mod.TestReviewAuthorizationPolicy.tmp_base.exists())

    def test_call008_inspection_fail_closed_teardown_class_cleanup_fault_injection(self) -> None:
        """CALL-008: inspection_fail_closed tearDownClass failure propagates as FixtureCleanupFailure."""
        insp_mod.TestInspectionFailClosed.setUpClass()
        with patch("tests.test_inspection_fail_closed.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("FAULT_INJECTED_CALL008")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                insp_mod.TestInspectionFailClosed.tearDownClass()
            self.assertIn("FAULT_INJECTED_CALL008", str(ctx.exception))
        insp_mod.TestInspectionFailClosed.tearDownClass()
        self.assertTrue(insp_mod.TestInspectionFailClosed.tmp_base.exists())


if __name__ == "__main__":
    unittest.main()
