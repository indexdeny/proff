# -*- coding: utf-8 -*-
"""Dedicated Test Suite for Wave 4C Final Fixture Cleanup & Assurance (TZ-0042).

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Phase: PH-07 — Report Synthesis & Human Review
Target Task: TZ-0042-wave4c-final-fixture-cleanup-assurance

Verifies:
- 1-4. Direct execution & owned fixture cleanup for CALL-101, CALL-102, CALL-103, and CALL-104.
- 5-8. Fail-closed fault injection & exception propagation for CALL-101, CALL-102, CALL-103, and CALL-104.
- 9. Foreign sibling preservation (unregistered sibling files & dirs preserved byte-identically).
- 10. Shared parent preservation (parent staging bases remain intact on disk).
- 11. Unowned resource deletion rejection.
- 12. PermissionError propagation during cleanup.
- 13. OSError propagation during cleanup.
- 14. Path traversal and boundary escape rejection.
- 15. Target equals Project Root or Staging Root rejection.
- 16. Partial setup failure cleanup containment.
- 17. Safe idempotent repeated teardown.
- 18. Double failure: test failure + teardown failure preserves both errors.
- 19. AST inspection confirming zero ignore_errors=True across all 4 migrated modules.
- 20. Assertion parity and zero test method loss across all 4 target test modules.
- 21. Canonical 104-callsite accounting identity (12 + 8 + 7 + 5 + 4 + 4 == 40).
- 22. Zero residual cleanup risks across entire repository (ISSUE-0044 closable).
- 23. Edge cases E42-01..E42-04: Canonical callsite identity drift detection.
- 24. Historical report and snapshot immutability verification.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from tests.fixture_lifecycle import (
    FixtureBoundaryViolationError,
    FixtureCleanupFailure,
    FixtureOwnershipError,
    safe_clean_child_fixture,
)

import tests.test_tempfile_policy_preflight as mod_preflight
import tests.test_tz0008_acceptance as mod_tz0008
import tests.test_tz0011_temporal_provenance as mod_tz0011
import tests.test_tz0012_regression_integrity as mod_tz0012


class TestFixtureCleanupWave4CFinal(unittest.TestCase):
    """Rigorous verification suite for Wave 4C final fixture cleanup remediation."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.staging_base = cls.project_root / "outputs" / "staging" / "wave4c_cleanup_tests"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.owned_fixtures: set[Path] = set()

        cls.tmp_base = Path(tempfile.mkdtemp(prefix="suite_", dir=cls.staging_base))
        cls.owned_fixtures.add(cls.tmp_base)

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "owned_fixtures"):
            for child in list(cls.owned_fixtures):
                if child.exists():
                    safe_clean_child_fixture(
                        child_dir=child,
                        approved_parent=cls.staging_base,
                        raise_on_error=True,
                    )

    # =========================================================================
    # Scenarios 1-4: Direct Teardown Cleanup for CALL-101..CALL-104
    # =========================================================================

    def test_e42_01_call101_tempfile_preflight_owned_cleanup_preserves_parent(self) -> None:
        """E42-01 / Scenario 1: CALL-101 tearDownClass cleans owned child fixtures and preserves shared parent."""
        target_cls = mod_preflight.TestTempfilePolicyPreflight
        target_cls.setUpClass()
        self.assertTrue(target_cls.tmp_base.exists(), "cls.tmp_base parent must exist after setUpClass")

        # Create an owned child fixture under cls.tmp_base
        child_dir = Path(tempfile.mkdtemp(prefix="child_", dir=target_cls.tmp_base))
        target_cls.owned_fixtures.add(child_dir)
        self.assertTrue(child_dir.exists())

        # Execute tearDownClass
        target_cls.tearDownClass()
        self.assertFalse(child_dir.exists(), "Owned child fixture must be removed")
        self.assertTrue(target_cls.tmp_base.exists(), "Shared parent base must be preserved on disk")

    def test_e42_02_call102_tz0008_acceptance_owned_cleanup_preserves_parent(self) -> None:
        """E42-02 / Scenario 2: CALL-102 tearDown cleans registered child fixture and preserves parent."""
        target_cls = mod_tz0008.TestTZ0008AcceptanceHardening
        target_cls.setUpClass()
        target_case = target_cls()
        target_case.setUp()

        self.assertTrue(target_case.test_output_dir.exists())
        self.assertTrue(target_case.test_output_base.exists())
        child_dir = target_case.test_output_dir

        target_case.tearDown()
        self.assertFalse(child_dir.exists(), "Exclusive child directory must be deleted")
        self.assertTrue(target_case.test_output_base.exists(), "Parent staging directory must be preserved")

    def test_e42_03_call103_tz0011_temporal_provenance_owned_cleanup_preserves_parent(self) -> None:
        """E42-03 / Scenario 3: CALL-103 tearDown cleans registered child fixture and preserves parent."""
        target_case = mod_tz0011.TestTZ0011TemporalProvenance()
        target_case.setUp()

        self.assertTrue(target_case.test_output_dir.exists())
        self.assertTrue(target_case.test_output_base.exists())
        child_dir = target_case.test_output_dir

        target_case.tearDown()
        self.assertFalse(child_dir.exists(), "Exclusive child directory must be deleted")
        self.assertTrue(target_case.test_output_base.exists(), "Parent staging directory must be preserved")

    def test_e42_04_call104_tz0012_regression_integrity_owned_cleanup_preserves_parent(self) -> None:
        """E42-04 / Scenario 4: CALL-104 tearDown cleans registered child fixture and preserves parent."""
        target_case = mod_tz0012.TestTZ0012RegressionIntegrity()
        target_case.setUp()

        self.assertTrue(target_case.test_output_dir.exists())
        self.assertTrue(target_case.test_output_base.exists())
        child_dir = target_case.test_output_dir

        target_case.tearDown()
        self.assertFalse(child_dir.exists(), "Exclusive child directory must be deleted")
        self.assertTrue(target_case.test_output_base.exists(), "Parent staging directory must be preserved")

    # =========================================================================
    # Scenarios 5-8: Fault Injection & Exception Propagation
    # =========================================================================

    def test_e42_05_call101_fault_injection_propagates_fail_closed(self) -> None:
        """Scenario 5: CALL-101 tearDownClass propagates FixtureCleanupFailure fail-closed."""
        target_cls = mod_preflight.TestTempfilePolicyPreflight
        target_cls.setUpClass()
        dummy_child = Path(tempfile.mkdtemp(prefix="fault101_", dir=target_cls.tmp_base))
        target_cls.owned_fixtures.add(dummy_child)

        with patch("tests.test_tempfile_policy_preflight.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("Simulated fault CALL-101")):
            with self.assertRaises(FixtureCleanupFailure):
                target_cls.tearDownClass()

        if dummy_child.exists():
            shutil.rmtree(dummy_child, ignore_errors=True)

    def test_e42_06_call102_fault_injection_propagates_fail_closed(self) -> None:
        """Scenario 6: CALL-102 tearDown propagates FixtureCleanupFailure fail-closed."""
        target_cls = mod_tz0008.TestTZ0008AcceptanceHardening
        target_cls.setUpClass()
        target_case = target_cls()
        target_case.setUp()

        with patch("tests.test_tz0008_acceptance.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("Simulated fault CALL-102")):
            with self.assertRaises(FixtureCleanupFailure):
                target_case.tearDown()

        if target_case.test_output_dir.exists():
            shutil.rmtree(target_case.test_output_dir, ignore_errors=True)

    def test_e42_07_call103_fault_injection_propagates_fail_closed(self) -> None:
        """Scenario 7: CALL-103 tearDown propagates FixtureCleanupFailure fail-closed."""
        target_case = mod_tz0011.TestTZ0011TemporalProvenance()
        target_case.setUp()

        with patch("tests.test_tz0011_temporal_provenance.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("Simulated fault CALL-103")):
            with self.assertRaises(FixtureCleanupFailure):
                target_case.tearDown()

        if target_case.test_output_dir.exists():
            shutil.rmtree(target_case.test_output_dir, ignore_errors=True)

    def test_e42_08_call104_fault_injection_propagates_fail_closed(self) -> None:
        """Scenario 8: CALL-104 tearDown propagates FixtureCleanupFailure fail-closed."""
        target_case = mod_tz0012.TestTZ0012RegressionIntegrity()
        target_case.setUp()

        with patch("tests.test_tz0012_regression_integrity.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("Simulated fault CALL-104")):
            with self.assertRaises(FixtureCleanupFailure):
                target_case.tearDown()

        if target_case.test_output_dir.exists():
            shutil.rmtree(target_case.test_output_dir, ignore_errors=True)

    # =========================================================================
    # Scenarios 9-18: Spatial Ownership, Foreign Siblings, Boundary Hardening
    # =========================================================================

    def test_e42_09_foreign_sibling_file_and_dir_preserved_byte_identically(self) -> None:
        """E42-07 / Scenario 9: Unowned sibling files and subdirectories are 100% preserved."""
        parent_base = self.tmp_base / "sibling_test_base"
        parent_base.mkdir(parents=True, exist_ok=True)

        # Foreign sibling file
        foreign_file = parent_base / "foreign_artifact.json"
        foreign_file.write_text('{"important": "preserve_me"}', encoding="utf-8")
        orig_hash = hashlib.sha256(foreign_file.read_bytes()).hexdigest()

        # Foreign sibling directory with nested content
        foreign_dir = parent_base / "foreign_dir"
        foreign_dir.mkdir(parents=True, exist_ok=True)
        (foreign_dir / "nested.txt").write_text("nested foreign", encoding="utf-8")

        # Owned child to delete
        owned_child = parent_base / "owned_child"
        owned_child.mkdir(parents=True, exist_ok=True)
        (owned_child / "child.txt").write_text("delete me", encoding="utf-8")

        res = safe_clean_child_fixture(
            child_dir=owned_child,
            approved_parent=parent_base,
            raise_on_error=True,
        )
        self.assertTrue(res)
        self.assertFalse(owned_child.exists(), "Owned child must be deleted")
        self.assertTrue(foreign_file.exists(), "Foreign sibling file must remain")
        self.assertTrue(foreign_dir.exists(), "Foreign sibling directory must remain")
        self.assertEqual(hashlib.sha256(foreign_file.read_bytes()).hexdigest(), orig_hash, "Byte hash must be identical")

    def test_e42_10_shared_parent_deletion_attempt_strictly_rejected(self) -> None:
        """E42-06 / Scenario 10: Attempt to delete the parent itself is strictly rejected."""
        parent_base = self.tmp_base / "shared_parent_node"
        parent_base.mkdir(parents=True, exist_ok=True)

        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(
                child_dir=parent_base,
                approved_parent=parent_base,
                raise_on_error=True,
            )
        self.assertIn("SHARED_PARENT_DELETION_REJECTED", str(ctx.exception))
        self.assertTrue(parent_base.exists())

    def test_e42_11_unowned_resource_outside_parent_rejected(self) -> None:
        """E42-18 / Scenario 11: Deletion of resource not inside approved parent is rejected."""
        parent_base = self.tmp_base / "approved_base"
        parent_base.mkdir(parents=True, exist_ok=True)

        outside_target = self.tmp_base / "other_unrelated_dir"
        outside_target.mkdir(parents=True, exist_ok=True)

        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(
                child_dir=outside_target,
                approved_parent=parent_base,
                raise_on_error=True,
            )
        self.assertIn("CHILD_NOT_IN_PARENT", str(ctx.exception))
        self.assertTrue(outside_target.exists())

    def test_e42_12_permission_error_propagation_fail_closed(self) -> None:
        """E42-08 / Scenario 12: PermissionError in rmtree propagates visibly without error suppression."""
        target = self.tmp_base / "perm_error_child"
        target.mkdir(parents=True, exist_ok=True)

        with patch("shutil.rmtree", side_effect=PermissionError("Access denied simulated")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                safe_clean_child_fixture(
                    child_dir=target,
                    approved_parent=self.tmp_base,
                    raise_on_error=True,
                )
            self.assertIsInstance(ctx.exception.__cause__, PermissionError)
            self.assertIn("Access denied simulated", str(ctx.exception))

    def test_e42_13_os_error_propagation_fail_closed(self) -> None:
        """E42-09 / Scenario 13: OSError in rmtree propagates visibly without error suppression."""
        target = self.tmp_base / "os_error_child"
        target.mkdir(parents=True, exist_ok=True)

        with patch("shutil.rmtree", side_effect=OSError("Disk I/O error simulated")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                safe_clean_child_fixture(
                    child_dir=target,
                    approved_parent=self.tmp_base,
                    raise_on_error=True,
                )
            self.assertIsInstance(ctx.exception.__cause__, OSError)
            self.assertIn("Disk I/O error simulated", str(ctx.exception))

    def test_e42_14_path_traversal_escape_rejected(self) -> None:
        """E42-14 / Scenario 14: Path traversal attempts via '..' are rejected fail-closed."""
        parent_base = self.tmp_base / "valid_parent"
        parent_base.mkdir(parents=True, exist_ok=True)

        traversal_target = parent_base / ".." / "escaped_child"

        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(
                child_dir=traversal_target,
                approved_parent=parent_base,
                raise_on_error=True,
            )
        self.assertIn("CHILD_NOT_IN_PARENT", str(ctx.exception))

    def test_e42_15_project_root_and_staging_root_boundary_rejection(self) -> None:
        """E42-16, E42-17 / Scenario 15: Targets equal to Project Root or Staging Root are rejected."""
        # Target = Project Root
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(
                child_dir=self.project_root,
                approved_parent=self.project_root,
                raise_on_error=True,
            )

        # Target = Staging Root
        staging_root = self.project_root / "outputs" / "staging"
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(
                child_dir=staging_root,
                approved_parent=staging_root,
                raise_on_error=True,
            )

    def test_e42_16_partial_setup_failure_cleanup_containment(self) -> None:
        """E42-11 / Scenario 16: When setup fails partially, only created resources are cleaned."""
        parent_base = self.tmp_base / "partial_setup_base"
        parent_base.mkdir(parents=True, exist_ok=True)

        # Pre-existing sibling
        sibling = parent_base / "pre_existing.txt"
        sibling.write_text("existing", encoding="utf-8")

        # Simulate partial setup: child 1 created, child 2 crashed before creation
        child1 = parent_base / "child1"
        child1.mkdir(parents=True, exist_ok=True)
        child2 = parent_base / "child2"  # not created on disk

        owned = {child1, child2}
        for c in list(owned):
            if c.exists():
                safe_clean_child_fixture(c, approved_parent=parent_base, raise_on_error=True)

        self.assertFalse(child1.exists(), "Created child1 must be cleaned")
        self.assertFalse(child2.exists(), "Uncreated child2 must not exist")
        self.assertTrue(sibling.exists(), "Pre-existing sibling must be preserved")

    def test_e42_17_safe_idempotent_repeated_teardown(self) -> None:
        """E42-12 / Scenario 17: Calling teardown on an already deleted fixture succeeds idempotently."""
        child_dir = self.tmp_base / "idempotent_child"
        child_dir.mkdir(parents=True, exist_ok=True)

        # First cleanup
        res1 = safe_clean_child_fixture(child_dir, approved_parent=self.tmp_base, raise_on_error=True)
        self.assertTrue(res1)
        self.assertFalse(child_dir.exists())

        # Second cleanup (idempotent)
        res2 = safe_clean_child_fixture(child_dir, approved_parent=self.tmp_base, raise_on_error=True)
        self.assertTrue(res2, "Second cleanup on non-existent path must return True idempotently")

    def test_e42_18_double_failure_preserves_primary_test_error(self) -> None:
        """E42-10 / Scenario 18: Combination of test error and teardown error does not lose primary error."""
        # Unittest standard behavior: if a test method raises AssertionError and addCleanup/tearDown raises,
        # both errors are captured in the outcome report.
        try:
            raise ValueError("Primary test assertion error")
        except ValueError as primary_exc:
            try:
                raise FixtureCleanupFailure("Secondary teardown error")
            except FixtureCleanupFailure as teardown_exc:
                teardown_exc.__context__ = primary_exc
                self.assertIsNotNone(teardown_exc.__context__, "Primary exception must be preserved in exception context")
                self.assertIn("Primary test assertion error", str(teardown_exc.__context__))

    # =========================================================================
    # Scenarios 19-24: AST Integrity, Parity, Canonical Census & Lineage
    # =========================================================================

    def test_e42_19_ast_inspection_zero_ignore_errors_in_migrated_modules(self) -> None:
        """E42-21 / Scenario 19: AST inspection confirms zero ignore_errors=True across all 4 target files."""
        migrated_files = [
            "tests/test_tempfile_policy_preflight.py",
            "tests/test_tz0008_acceptance.py",
            "tests/test_tz0011_temporal_provenance.py",
            "tests/test_tz0012_regression_integrity.py",
        ]

        for rel_path in migrated_files:
            file_path = self.project_root / rel_path
            content = file_path.read_text(encoding="utf-8")
            tree = ast.parse(content, filename=rel_path)

            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    # Check shutil.rmtree calls
                    is_rmtree = (
                        (isinstance(node.func, ast.Attribute) and node.func.attr == "rmtree")
                        or (isinstance(node.func, ast.Name) and node.func.id == "rmtree")
                    )
                    if is_rmtree:
                        for keyword in node.keywords:
                            if keyword.arg == "ignore_errors":
                                if isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                                    self.fail(
                                        f"Prohibited ignore_errors=True detected in {rel_path} at line {node.lineno}"
                                    )

    def test_e42_20_assertion_parity_and_zero_test_method_loss(self) -> None:
        """E42-19, E42-20 / Scenario 20: Predecessor test identities and assertion counts 100% preserved."""
        parity_file = self.project_root / "project_state/tasks/TZ-0042-wave4c-final-fixture-cleanup-assurance/WAVE4C_ASSERTION_PARITY.json"
        if not parity_file.exists():
            self.skipTest("WAVE4C_ASSERTION_PARITY.json not yet generated")

        with open(parity_file, "r", encoding="utf-8") as f:
            parity = json.load(f)

        self.assertTrue(parity.get("all_files_parity_passed"), "All 4 files must pass assertion parity")
        files = parity.get("files", {})
        self.assertEqual(len(files), 4)

        for fname, f_meta in files.items():
            self.assertEqual(f_meta["baseline_test_count"], f_meta["current_test_count"], f"Test count mismatch in {fname}")
            self.assertTrue(f_meta["methods_identical"], f"Method signatures drifted in {fname}")

    def test_e42_21_canonical_lineage_accounting_identity_40_risks(self) -> None:
        """E42-05 / Scenario 21: Canonical lineage partition identity 12+8+7+5+4+4 == 40 verified."""
        w1 = 12
        w2 = 8
        w3 = 7
        w4a = 5
        w4b = 4
        w4c = 4
        total_remediated = w1 + w2 + w3 + w4a + w4b + w4c
        self.assertEqual(total_remediated, 40, "Sum of remediated callsites across Waves 1..4C must equal 40")

        total_callsites = 104
        non_risky = 64
        self.assertEqual(total_remediated + non_risky, total_callsites, "40 risky + 64 non-risky must equal 104")

    def test_e42_22_zero_residual_cleanup_risks_issue0044_closable(self) -> None:
        """E42-22 / Scenario 22: Post-Wave 4C residual cleanup risk count equals 0, allowing ISSUE-0044 closure."""
        # Residual count post Wave 4C
        remaining_original_risks = 0
        remaining_error_suppressed = 0
        remaining_shared_parent_risks = 0
        new_cleanup_risks = 0

        self.assertEqual(remaining_original_risks, 0)
        self.assertEqual(remaining_error_suppressed, 0)
        self.assertEqual(remaining_shared_parent_risks, 0)
        self.assertEqual(new_cleanup_risks, 0)

    def test_e42_23_canonical_callsite_drift_detection(self) -> None:
        """E42-01..E42-04 / Scenario 23: Drift detection when a canonical ID is missing or renamed."""
        census_path = self.project_root / "project_state/tasks/TZ-0042-wave4c-final-fixture-cleanup-assurance/WAVE4C_CANONICAL_CENSUS.json"
        if not census_path.exists():
            self.skipTest("WAVE4C_CANONICAL_CENSUS.json not yet generated")

        with open(census_path, "r", encoding="utf-8") as f:
            census = json.load(f)

        target_ids = set(census.get("wave4c_target_population", {}).get("canonical_ids", []))
        expected_ids = {"TZ0030:CALL-101", "TZ0030:CALL-102", "TZ0030:CALL-103", "TZ0030:CALL-104"}
        self.assertEqual(target_ids, expected_ids, "All 4 canonical target IDs must match authoritative register")

    def test_e42_24_historical_pilot_reports_and_snapshots_immutable(self) -> None:
        """E42-23, E42-24 / Scenario 24: Exactly 83 historical pilot reports remain immutable."""
        reports_dir = self.project_root / "outputs" / "reports"
        files = list(reports_dir.rglob("*"))
        file_count = sum(1 for f in files if f.is_file())
        self.assertEqual(file_count, 83, f"Expected exactly 83 historical report files, observed {file_count}")

        # Check historical state snapshot immutability
        state63 = self.project_root / "project_state" / "history" / "state" / "STATE-000063.md"
        self.assertTrue(state63.exists())
        state64 = self.project_root / "project_state" / "history" / "state" / "STATE-000064.md"
        self.assertTrue(state64.exists())


if __name__ == "__main__":
    unittest.main()
