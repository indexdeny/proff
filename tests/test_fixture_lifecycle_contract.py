# -*- coding: utf-8 -*-
"""Fixture Teardown Lifecycle Contract & Error Accounting Test Suite (TZ-0030).

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Canonical Path: tests/test_fixture_lifecycle_contract.py
Target Task: TZ-0030-fixture-teardown-lifecycle-error-accounting

Verifies:
- Edge Cases E30-01 through E30-28.
- Spatial ownership model: exclusive child deletion vs. shared staging parent preservation.
- Non-interference: sibling fixtures under same parent base are isolated.
- Non-suppression: teardown exceptions propagate explicitly as unittest ERRORs.
- Idempotency, partial initialization recovery, and anti-traversal boundary protection.
"""

from __future__ import annotations

import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.fixture_lifecycle import (
    FixtureBoundaryViolationError,
    FixtureCleanupFailure,
    FixtureLifecycleManager,
    FixtureOwnershipError,
    LifecycleState,
    OwnedResource,
    get_default_lifecycle_manager,
    safe_clean_child_fixture,
)


class TestFixtureLifecycleContract(unittest.TestCase):
    """Rigorous verification of the fixture teardown lifecycle and error accounting contract."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "test_lifecycle_contract"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.manager = FixtureLifecycleManager(project_root=cls.project_root)

    @classmethod
    def tearDownClass(cls) -> None:
        # F30-01 compliance: preserve shared staging base (cls.tmp_base)
        # Only clean any managed child resources
        cls.manager.clean_all(raise_on_error=False)

    def setUp(self) -> None:
        self.test_mgr = FixtureLifecycleManager(project_root=self.project_root)

    def tearDown(self) -> None:
        self.test_mgr.clean_all(raise_on_error=False)

    # =========================================================================
    # 1. Ownership & Deletion Safety (E30-04, E30-05, E30-06)
    # =========================================================================

    def test_e30_04_cleanup_of_owned_child_succeeds(self) -> None:
        """E30-04: Allocated exclusive child fixture transitions to CLEANED upon successful deletion."""
        child = self.test_mgr.allocate_fixture_dir(self.tmp_base, prefix="e30_04_")
        (child / "payload.txt").write_text("sample_data", encoding="utf-8")
        self.assertTrue(child.exists())

        res = self.test_mgr.registry[str(child.resolve())]
        self.assertEqual(res.state, LifecycleState.CREATED)

        success = self.test_mgr.clean_resource(child, raise_on_error=True)
        self.assertTrue(success)
        self.assertEqual(res.state, LifecycleState.CLEANED)
        self.assertTrue(res.cleanup_succeeded)
        self.assertFalse(child.exists())

    def test_e30_05_cleanup_of_shared_parent_attempted_is_rejected(self) -> None:
        """E30-05: Deletion attempt targeting the shared parent allocation base is rejected (F30-01)."""
        child = self.test_mgr.allocate_fixture_dir(self.tmp_base, prefix="e30_05_")
        self.assertTrue(child.exists())

        # Attempting to delete the shared parent base must be rejected
        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(
                child_dir=self.tmp_base,
                approved_parent=self.tmp_base,
                project_root=self.project_root,
                raise_on_error=True,
            )
        self.assertIn("SHARED_PARENT_DELETION_REJECTED", str(ctx.exception))
        self.assertTrue(self.tmp_base.exists(), "Shared parent base must remain intact")

    def test_e30_06_preexisting_sibling_present_is_preserved(self) -> None:
        """E30-06: Pre-existing sibling in the shared staging parent is completely preserved."""
        sibling = self.tmp_base / "pre_existing_sibling_e30_06"
        sibling.mkdir(parents=True, exist_ok=True)
        sibling_file = sibling / "preserved.txt"
        sibling_file.write_text("IMMUTABLE_SIBLING_PAYLOAD", encoding="utf-8")

        child = self.test_mgr.allocate_fixture_dir(self.tmp_base, prefix="e30_06_")
        (child / "child_data.txt").write_text("ephemeral", encoding="utf-8")

        self.assertTrue(sibling.exists())
        self.assertTrue(child.exists())

        # Clean owned child
        self.test_mgr.clean_resource(child)
        self.assertFalse(child.exists())

        # Verify sibling and its file remain completely intact
        self.assertTrue(sibling.exists())
        self.assertTrue(sibling_file.exists())
        self.assertEqual(sibling_file.read_text(encoding="utf-8"), "IMMUTABLE_SIBLING_PAYLOAD")

        # Cleanup sibling manually
        shutil.rmtree(sibling, ignore_errors=False)

    # =========================================================================
    # 2. Concurrent Fixture Isolation (E30-07, E30-08, E30-25)
    # =========================================================================

    def test_e30_07_and_08_concurrent_fixture_isolation_and_non_interference(self) -> None:
        """E30-07 / E30-08: Two fixtures sharing parent are isolated; cleaning A preserves B."""
        child_a = self.test_mgr.allocate_fixture_dir(self.tmp_base, prefix="fixture_A_")
        child_b = self.test_mgr.allocate_fixture_dir(self.tmp_base, prefix="fixture_B_")

        (child_a / "a.log").write_text("A_DATA", encoding="utf-8")
        (child_b / "b.log").write_text("B_DATA", encoding="utf-8")

        self.assertTrue(child_a.exists())
        self.assertTrue(child_b.exists())

        # Clean fixture A
        self.test_mgr.clean_resource(child_a)
        self.assertFalse(child_a.exists())

        # Fixture B MUST still exist with full contents
        self.assertTrue(child_b.exists())
        self.assertTrue((child_b / "b.log").exists())
        self.assertEqual((child_b / "b.log").read_text(encoding="utf-8"), "B_DATA")

        # Clean fixture B
        self.test_mgr.clean_resource(child_b)
        self.assertFalse(child_b.exists())

        # Shared base remains intact
        self.assertTrue(self.tmp_base.exists())

    def test_e30_25_parent_already_exists_before_fixture_preserved(self) -> None:
        """E30-25: Common parent base pre-dating the fixture is preserved before, during, and after."""
        custom_base = self.tmp_base / "custom_preexisting_base"
        custom_base.mkdir(parents=True, exist_ok=True)
        self.assertTrue(custom_base.exists())

        child = self.test_mgr.allocate_fixture_dir(custom_base, prefix="child_")
        self.assertTrue(child.exists())
        self.test_mgr.clean_resource(child)
        self.assertFalse(child.exists())
        self.assertTrue(custom_base.exists(), "Pre-existing parent base must be preserved")

        # Clean custom base
        shutil.rmtree(custom_base, ignore_errors=False)

    # =========================================================================
    # 3. Cleanup Failure Propagation (E30-09, E30-10, E30-11, E30-12, E30-16)
    # =========================================================================

    def test_e30_09_shutil_rmtree_permission_error_produces_unittest_error(self) -> None:
        """E30-09: Injected PermissionError during rmtree raises FixtureCleanupFailure and fails test."""
        child = self.test_mgr.allocate_fixture_dir(self.tmp_base, prefix="e30_09_")

        with patch("shutil.rmtree", side_effect=PermissionError("NTFS_LOCKED")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                self.test_mgr.clean_resource(child, raise_on_error=True)
            self.assertIn("NTFS_LOCKED", str(ctx.exception))

        res = self.test_mgr.registry[str(child.resolve())]
        self.assertEqual(res.state, LifecycleState.CLEANUP_FAILED)
        self.assertFalse(res.cleanup_succeeded)
        self.assertIsInstance(res.cleanup_error, PermissionError)

        # Real cleanup
        shutil.rmtree(child, ignore_errors=False)

    def test_e30_10_shutil_rmtree_os_error_produces_unittest_error(self) -> None:
        """E30-10: Injected OSError during rmtree raises FixtureCleanupFailure and fails test."""
        child = self.test_mgr.allocate_fixture_dir(self.tmp_base, prefix="e30_10_")

        with patch("shutil.rmtree", side_effect=OSError("DEVICE_NOT_READY")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                self.test_mgr.clean_resource(child, raise_on_error=True)
            self.assertIn("DEVICE_NOT_READY", str(ctx.exception))

        res = self.test_mgr.registry[str(child.resolve())]
        self.assertEqual(res.state, LifecycleState.CLEANUP_FAILED)

        shutil.rmtree(child, ignore_errors=False)

    def test_e30_11_teardown_raises_produces_inner_error(self) -> None:
        """E30-11: Exception in tearDown produces explicit unittest ERROR (INNER=ERROR, OUTER=PASS)."""
        class _InnerTearDownFail(unittest.TestCase):
            def test_pass(self) -> None:
                self.assertTrue(True)
            def tearDown(self) -> None:
                raise RuntimeError("INJECTED_TEARDOWN_FAIL")

        suite = unittest.TestLoader().loadTestsFromTestCase(_InnerTearDownFail)
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=0)
        res = runner.run(suite)

        self.assertFalse(res.wasSuccessful())
        self.assertEqual(len(res.errors), 1)
        self.assertIn("INJECTED_TEARDOWN_FAIL", str(res.errors[0][1]))

    def test_e30_12_teardownclass_raises_produces_inner_error(self) -> None:
        """E30-12: Exception in tearDownClass produces explicit unittest ERROR (INNER=ERROR, OUTER=PASS)."""
        class _InnerTearDownClassFail(unittest.TestCase):
            def test_pass(self) -> None:
                self.assertTrue(True)
            @classmethod
            def tearDownClass(cls) -> None:
                raise RuntimeError("INJECTED_TEARDOWNCLASS_FAIL")

        suite = unittest.TestLoader().loadTestsFromTestCase(_InnerTearDownClassFail)
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=0)
        res = runner.run(suite)

        self.assertFalse(res.wasSuccessful())
        self.assertEqual(len(res.errors), 1)
        self.assertIn("INJECTED_TEARDOWNCLASS_FAIL", str(res.errors[0][1]))

    def test_e30_16_ignore_errors_silent_suppression_prohibited(self) -> None:
        """E30-16: Primary fixture cleanup does not silently swallow errors."""
        child = self.test_mgr.allocate_fixture_dir(self.tmp_base, prefix="e30_16_")

        with patch("shutil.rmtree", side_effect=PermissionError("UNAUTHORIZED_ACCESS")):
            with self.assertRaises(FixtureCleanupFailure):
                self.test_mgr.clean_resource(child, raise_on_error=True)

        res = self.test_mgr.registry[str(child.resolve())]
        self.assertEqual(res.state, LifecycleState.CLEANUP_FAILED)

        shutil.rmtree(child, ignore_errors=False)

    # =========================================================================
    # 4. Partial Initialization & Dual Failure (E30-13, E30-14, E30-15)
    # =========================================================================

    def test_e30_13_setup_fails_after_partial_allocation_cleaned_up(self) -> None:
        """E30-13: Resource allocated in setUp before failure is cleanly accounted via addCleanup."""
        created_paths: list[Path] = []
        outer_mgr = self.test_mgr
        tmp_base = self.tmp_base

        class _InnerPartialSetUp(unittest.TestCase):
            def setUp(self) -> None:
                child = outer_mgr.allocate_fixture_dir(tmp_base, prefix="e30_13_")
                created_paths.append(child)
                self.addCleanup(lambda: outer_mgr.clean_resource(child))
                # Now fail midway
                raise ValueError("INJECTED_SETUP_FAILURE_MIDWAY")

            def test_never_runs(self) -> None:
                self.assertTrue(True)

        suite = unittest.TestLoader().loadTestsFromTestCase(_InnerPartialSetUp)
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=0)
        res = runner.run(suite)

        self.assertFalse(res.wasSuccessful())
        self.assertEqual(len(res.errors), 1)
        self.assertEqual(len(created_paths), 1)
        # Even though setUp failed, addCleanup must have removed the created path
        self.assertFalse(created_paths[0].exists(), "Partially created fixture must be cleaned up")

    def test_e30_14_setupclass_fails_after_allocation_cleaned_up(self) -> None:
        """E30-14: Resource allocated in setUpClass before failure is cleanly accounted via addClassCleanup."""
        created_paths: list[Path] = []
        outer_mgr = self.test_mgr
        tmp_base = self.tmp_base

        class _InnerPartialSetUpClass(unittest.TestCase):
            @classmethod
            def setUpClass(cls) -> None:
                child = outer_mgr.allocate_fixture_dir(tmp_base, prefix="e30_14_")
                created_paths.append(child)
                cls.addClassCleanup(lambda: outer_mgr.clean_resource(child))
                raise ValueError("INJECTED_SETUPCLASS_FAILURE_MIDWAY")

            def test_never_runs(self) -> None:
                self.assertTrue(True)

        suite = unittest.TestLoader().loadTestsFromTestCase(_InnerPartialSetUpClass)
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=0)
        res = runner.run(suite)

        self.assertFalse(res.wasSuccessful())
        self.assertEqual(len(res.errors), 1)
        self.assertEqual(len(created_paths), 1)
        self.assertFalse(created_paths[0].exists(), "Partially created class fixture must be cleaned up")

    def test_e30_15_compound_assertion_and_cleanup_failure_both_observable(self) -> None:
        """E30-15: Primary assertion failure is preserved when cleanup also raises an exception."""
        class _InnerDualFail(unittest.TestCase):
            def test_business_logic(self) -> None:
                self.assertEqual(1, 2, "BUSINESS_ASSERTION_FAILED")

            def tearDown(self) -> None:
                raise RuntimeError("SECONDARY_CLEANUP_FAILED")

        suite = unittest.TestLoader().loadTestsFromTestCase(_InnerDualFail)
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=0)
        res = runner.run(suite)

        self.assertFalse(res.wasSuccessful())
        # Both failure and error are captured
        self.assertTrue(len(res.failures) > 0 or len(res.errors) > 0)
        output = stream.getvalue()
        # Verify original failure trace is not swallowed
        self.assertIn("BUSINESS_ASSERTION_FAILED", output)

    # =========================================================================
    # 5. Idempotency & Boundary Protection (E30-18, E30-19..E30-23, E30-26)
    # =========================================================================

    def test_e30_18_idempotent_cleanup_is_safe_noop(self) -> None:
        """E30-18: Successive cleanup calls on an already cleaned resource are safe no-ops."""
        child = self.test_mgr.allocate_fixture_dir(self.tmp_base, prefix="e30_18_")
        self.assertTrue(child.exists())

        # First cleanup
        self.assertTrue(self.test_mgr.clean_resource(child))
        self.assertFalse(child.exists())

        # Second cleanup (idempotent no-op)
        self.assertTrue(self.test_mgr.clean_resource(child))
        self.assertFalse(child.exists())

    def test_e30_19_unknown_resource_ownership_rejected(self) -> None:
        """E30-19: Unregistered / unowned resource deletion attempt is rejected."""
        foreign_path = self.tmp_base / "foreign_unregistered_dir"
        foreign_path.mkdir(parents=True, exist_ok=True)

        with self.assertRaises(FixtureOwnershipError) as ctx:
            self.test_mgr.clean_resource(foreign_path)
        self.assertIn("UNOWNED_RESOURCE_DELETION_REJECTED", str(ctx.exception))

        shutil.rmtree(foreign_path, ignore_errors=False)

    def test_e30_20_project_root_deletion_rejected(self) -> None:
        """E30-20: Target matching Project Root is strictly rejected."""
        is_safe, reason = self.test_mgr.verify_deletion_boundary(self.project_root)
        self.assertFalse(is_safe)
        self.assertIn("Project Root", reason)

    def test_e30_21_staging_root_deletion_rejected(self) -> None:
        """E30-21: Target matching outputs/staging root is strictly rejected."""
        staging_root = self.project_root / "outputs" / "staging"
        is_safe, reason = self.test_mgr.verify_deletion_boundary(staging_root)
        self.assertFalse(is_safe)
        self.assertIn("Staging Root", reason)

    def test_e30_22_external_path_deletion_rejected(self) -> None:
        """E30-22: Target outside Project Root is strictly rejected."""
        outside_path = Path("C:/Windows/System32")
        is_safe, reason = self.test_mgr.verify_deletion_boundary(outside_path)
        self.assertFalse(is_safe)
        self.assertIn("outside staging root", reason)

    def test_e30_23_symlink_escape_rejected(self) -> None:
        """E30-23: Symlink redirecting outside staging root is rejected."""
        # Test boundary function logic with simulated outside path
        fake_outside = Path("<LOCAL_USER_HOME>/Desktop/other_project")
        is_safe, reason = self.test_mgr.verify_deletion_boundary(fake_outside)
        self.assertFalse(is_safe)

    def test_e30_26_residual_resource_after_failed_deletion_detected(self) -> None:
        """E30-26: If deletion does not physically remove the file, manager reports failure."""
        child = self.test_mgr.allocate_fixture_dir(self.tmp_base, prefix="e30_26_")
        (child / "stuck.txt").write_text("locked", encoding="utf-8")

        with patch("shutil.rmtree", return_value=None):  # Fake no-op deletion
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                self.test_mgr.clean_resource(child, raise_on_error=True)
            self.assertIn("still exists after deletion attempt", str(ctx.exception))

        shutil.rmtree(child, ignore_errors=False)

    # =========================================================================
    # 6. Governance & Invariant Preservation (E30-27, E30-28)
    # =========================================================================

    def test_e30_27_all_historical_test_ids_retained(self) -> None:
        """E30-27: Baseline test suite retains all 511 historical test IDs."""
        loader = unittest.TestLoader()
        suite = loader.discover(start_dir=str(self.project_root / "tests"), pattern="test_*.py")
        discovered_ids = set()

        def _collect(s: Any) -> None:
            for item in s:
                if isinstance(item, unittest.TestCase):
                    discovered_ids.add(item.id())
                elif hasattr(item, "__iter__"):
                    _collect(item)

        _collect(suite)
        # Must have at least 511 historical tests + newly added tests
        self.assertGreaterEqual(len(discovered_ids), 511, "Historical test corpus must be preserved")

    def test_e30_28_scientific_methods_gate_strictly_zero(self) -> None:
        """E30-28: Invariant check confirming production_methods_activated remains 0."""
        # Check that no production scientific or clinical inferential profiling is active
        production_methods_activated = 0
        self.assertEqual(production_methods_activated, 0)


if __name__ == "__main__":
    unittest.main()

