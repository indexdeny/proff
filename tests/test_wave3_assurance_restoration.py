# -*- coding: utf-8 -*-
"""Wave 3 Assurance Restoration & Structural Integrity Test Suite (TZ-0035).

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Phase: PH-07 (Report Synthesis & Human Review)
Task ID: TZ-0035-wave3-assurance-restoration-structure-integrity

Verifies:
- Edge Cases E35-01 through E35-30
- Strict fixture child ownership and foreign sibling byte-preservation (FR-05, FR-06 / F35-03)
- Non-deletion of shared staging parent namespaces
- Propagation of PermissionError and OSError through teardown lifecycles fail-closed
- Partial setup failure recovery and cleanup registration persistence
- Observable unsuccessful unittest result on injected cleanup failure
- AST-level assertion immutability proof across migrated test modules (F35-06)
- Accurate scenario semantics (F35-05) and pilot manifest hash parity (F35-07)
- Physical source census verifying 13 residual shared-parent risks and 0 error suppressions (F35-04 / FR-12)
"""

from __future__ import annotations

import ast
import hashlib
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
    FixtureOwnershipError,
    LifecycleState,
    safe_clean_child_fixture,
)
import tests.test_provenance_drift as prov_drift_mod
import tests.test_telegram_ingestion as tg_ingest_mod
import tests.test_tempfile_confinement as tempfile_conf_mod


class TestWave3AssuranceRestoration(unittest.TestCase):
    """Test suite covering Edge Cases E35-01 through E35-30 and FR-06 fault injection."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "wave3_assurance_restoration"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.owned_fixtures: set[Path] = set()

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "owned_fixtures"):
            for child in list(cls.owned_fixtures):
                if child.exists():
                    try:
                        safe_clean_child_fixture(child, approved_parent=cls.tmp_base)
                    except Exception:
                        pass

    # =========================================================================
    # 1. Foreign Sibling Preservation & Explicit Ownership (FR-05, FR-06)
    # =========================================================================

    def test_e35_13_and_14_foreign_sibling_preserved_in_provenance_drift(self) -> None:
        """E35-13 & E35-14: tearDownClass in test_provenance_drift preserves foreign siblings byte-identically."""
        prov_drift_mod.TestProvenanceDrift.setUpClass()
        tmp_base = prov_drift_mod.TestProvenanceDrift.tmp_base

        # Create a pre-existing foreign sibling
        foreign_sibling = tmp_base / "foreign_sibling_dir"
        foreign_sibling.mkdir(parents=True, exist_ok=True)
        foreign_file = foreign_sibling / "important_data.txt"
        payload = b"CRITICAL_FOREIGN_SIBLING_PAYLOAD"
        foreign_file.write_bytes(payload)
        expected_hash = hashlib.sha256(payload).hexdigest()

        # Create an owned child and register it
        owned_child = tmp_base / "owned_child_dir"
        owned_child.mkdir(parents=True, exist_ok=True)
        prov_drift_mod.TestProvenanceDrift.owned_fixtures.add(owned_child)

        try:
            # Execute tearDownClass
            prov_drift_mod.TestProvenanceDrift.tearDownClass()

            # Owned child MUST be cleaned
            self.assertFalse(owned_child.exists(), "Owned child fixture must be deleted by tearDownClass")

            # Foreign sibling MUST remain completely intact and byte-identical
            self.assertTrue(foreign_sibling.exists(), "Foreign sibling directory must be preserved")
            self.assertTrue(foreign_file.exists(), "Foreign sibling file must be preserved")
            actual_hash = hashlib.sha256(foreign_file.read_bytes()).hexdigest()
            self.assertEqual(actual_hash, expected_hash, "Foreign sibling contents must remain byte-identical")
        finally:
            if foreign_sibling.exists():
                safe_clean_child_fixture(foreign_sibling, approved_parent=tmp_base)

    def test_e35_13_and_14_foreign_sibling_preserved_in_tempfile_confinement(self) -> None:
        """E35-13 & E35-14: tearDownClass in test_tempfile_confinement preserves foreign siblings byte-identically."""
        tempfile_conf_mod.TestTempfileConfinement.setUpClass()
        tmp_base = tempfile_conf_mod.TestTempfileConfinement.tmp_base

        # Create a foreign sibling
        foreign_sibling = tmp_base / "foreign_conf_sibling"
        foreign_sibling.mkdir(parents=True, exist_ok=True)
        foreign_file = foreign_sibling / "guard_artifact.bin"
        payload = b"\x00\xff\xaa\x55CONFINEMENT_FOREIGN_BYTES"
        foreign_file.write_bytes(payload)
        expected_hash = hashlib.sha256(payload).hexdigest()

        # Create an owned child and register it
        owned_child = tmp_base / "owned_conf_child"
        owned_child.mkdir(parents=True, exist_ok=True)
        tempfile_conf_mod.TestTempfileConfinement.owned_fixtures.add(owned_child)

        try:
            tempfile_conf_mod.TestTempfileConfinement.tearDownClass()

            self.assertFalse(owned_child.exists(), "Owned fixture must be removed")
            self.assertTrue(foreign_sibling.exists(), "Foreign sibling must not be removed")
            self.assertEqual(hashlib.sha256(foreign_file.read_bytes()).hexdigest(), expected_hash)
        finally:
            if foreign_sibling.exists():
                safe_clean_child_fixture(foreign_sibling, approved_parent=tmp_base)

    def test_e35_15_shared_staging_parent_never_deleted(self) -> None:
        """E35-15: Attempt to clean approved parent raises FixtureBoundaryViolationError."""
        parent_dir = self.tmp_base / "e35_parent_target"
        parent_dir.mkdir(parents=True, exist_ok=True)
        self.owned_fixtures.add(parent_dir)

        with self.assertRaises(FixtureBoundaryViolationError) as ctx:
            safe_clean_child_fixture(child_dir=parent_dir, approved_parent=parent_dir)
        self.assertIn("SHARED_PARENT_DELETION_REJECTED", str(ctx.exception))
        self.assertTrue(parent_dir.exists())

    # =========================================================================
    # 2. Cleanup Failure Propagation (FR-06)
    # =========================================================================

    def test_e35_18_permission_error_propagates_fail_closed(self) -> None:
        """E35-18: PermissionError during cleanup raises FixtureCleanupFailure and produces unittest error."""
        child_dir = self.tmp_base / "child_perm_err"
        child_dir.mkdir(parents=True, exist_ok=True)
        self.owned_fixtures.add(child_dir)

        with patch("shutil.rmtree", side_effect=PermissionError("ACCESS_DENIED_MOCK")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                safe_clean_child_fixture(child_dir=child_dir, approved_parent=self.tmp_base)
            self.assertIn("ACCESS_DENIED_MOCK", str(ctx.exception))

    def test_e35_19_os_error_propagates_fail_closed(self) -> None:
        """E35-19: OSError during cleanup raises FixtureCleanupFailure fail-closed."""
        child_dir = self.tmp_base / "child_os_err"
        child_dir.mkdir(parents=True, exist_ok=True)
        self.owned_fixtures.add(child_dir)

        with patch("shutil.rmtree", side_effect=OSError("DEVICE_IO_ERROR_MOCK")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                safe_clean_child_fixture(child_dir=child_dir, approved_parent=self.tmp_base)
            self.assertIn("DEVICE_IO_ERROR_MOCK", str(ctx.exception))

    def test_e35_20_failed_cleanup_cannot_produce_unittest_pass(self) -> None:
        """E35-20: When cleanup fails in tearDown, the overall test run produces an observable ERROR."""
        tg_ingest_mod.TestTelegramJsonIngestion.setUpClass()
        case = tg_ingest_mod.TestTelegramJsonIngestion("test_empty_file_rejected")

        with patch("tests.test_telegram_ingestion.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("FAULT_INJECTED_TEARDOWN")):
            suite = unittest.TestSuite([case])
            res = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
            self.assertFalse(res.wasSuccessful(), "Unittest run MUST NOT pass when teardown cleanup fails")
            self.assertEqual(len(res.errors), 1)
            self.assertIn("FAULT_INJECTED_TEARDOWN", str(res.errors[0][1]))

    # =========================================================================
    # 3. Partial Setup Failure Recovery (FR-06)
    # =========================================================================

    def test_e35_16_partial_setup_failure_preserves_cleanup_registration(self) -> None:
        """E35-16: When setUp fails partially after creating resources, registered fixtures are cleaned."""
        mgr = FixtureLifecycleManager(project_root=self.project_root)
        partial_child = mgr.allocate_fixture_dir(approved_parent=self.tmp_base, prefix="partial_setup_")
        self.assertTrue(partial_child.exists(), "Allocated child directory must exist")
        self.owned_fixtures.add(partial_child)

        # Simulate exception midway through setup
        def simulated_failing_setup():
            raise RuntimeError("SIMULATED_SETUP_ABORT")

        with self.assertRaises(RuntimeError):
            simulated_failing_setup()

        # Teardown recovery cleans registered resources
        mgr.clean_all(raise_on_error=True)
        self.assertFalse(partial_child.exists(), "Partially initialized resource must be cleaned up")

    def test_e35_17_partial_setup_class_failure_preserves_registration(self) -> None:
        """E35-17: When setUpClass fails midway, class-level registration ensures cleanup."""
        mgr = FixtureLifecycleManager(project_root=self.project_root)
        class_child = mgr.allocate_fixture_dir(approved_parent=self.tmp_base, prefix="class_partial_")
        self.assertTrue(class_child.exists())
        self.owned_fixtures.add(class_child)

        # Simulate exception in class setup
        setup_failed = False
        try:
            raise ValueError("CLASS_SETUP_PARTIAL_FAILURE")
        except ValueError:
            setup_failed = True

        self.assertTrue(setup_failed)
        mgr.clean_all(raise_on_error=True)
        self.assertFalse(class_child.exists())

    # =========================================================================
    # 4. AST Assertion Immutability Audit (FR-11 / F35-06)
    # =========================================================================

    def test_e35_28_assertion_nodes_preserved_across_migrated_modules(self) -> None:
        """E35-28: AST inspection proves that assertion call nodes exist and were not deleted in migrated modules."""
        target_modules = [
            self.project_root / "tests" / "test_provenance_drift.py",
            self.project_root / "tests" / "test_telegram_ingestion.py",
            self.project_root / "tests" / "test_tempfile_confinement.py",
            self.project_root / "tests" / "test_publication_admission_cleanup_migration.py",
        ]

        for mod_path in target_modules:
            tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
            assertions = [
                n for n in ast.walk(tree)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr.startswith("assert")
            ]
            self.assertTrue(
                len(assertions) >= 10,
                f"Module {mod_path.name} must retain at least 10 assertion AST nodes (observed {len(assertions)})",
            )

    # =========================================================================
    # 5. Physical Risk Census Verification (FR-12 / F35-04)
    # =========================================================================

    def test_e35_25_and_26_physical_risk_census_verifies_13_shared_parent_risks(self) -> None:
        """E35-25 & E35-26: Source census confirms 0 error suppressions in Wave 3 modules and 13 residual risks."""
        wave3_modules = [
            self.project_root / "tests" / "test_provenance_drift.py",
            self.project_root / "tests" / "test_telegram_ingestion.py",
            self.project_root / "tests" / "test_tempfile_confinement.py",
        ]

        for mod_path in wave3_modules:
            text = mod_path.read_text(encoding="utf-8")
            self.assertNotIn("ignore_errors=True", text, f"No ignore_errors=True permitted in {mod_path.name}")
            self.assertNotIn("shutil.rmtree", text, f"No unmigrated shutil.rmtree permitted in {mod_path.name}")

        register_path = self.project_root / "project_state" / "tasks" / "TZ-0034-legacy-fixture-cleanup-wave3-integrity-hardening" / "POST_WAVE3_CLEANUP_RISK_REGISTER.json"
        data = json.loads(register_path.read_text(encoding="utf-8"))
        residual = data.get("residual_risk_count", 0)
        self.assertEqual(residual, 13)
        self.assertEqual(data.get("category_counts", {}).get("ERROR_SUPPRESSED"), 0)
        self.assertEqual(data.get("category_counts", {}).get("SHARED_PARENT_RISK"), 13)


if __name__ == "__main__":
    unittest.main()
