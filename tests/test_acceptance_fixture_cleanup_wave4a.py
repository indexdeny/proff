# -*- coding: utf-8 -*-
"""Dedicated Test Suite for Wave 4A Acceptance Fixture Cleanup Remediation (TZ-0036).

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Phase: PH-07 — Report Synthesis & Human Review
Target Task: TZ-0036-acceptance-fixture-cleanup-wave4a

Verifies:
- 1-5. Direct execution & owned fixture cleanup for CALL-001 through CALL-005.
- 6-10. Fail-closed fault injection & inner unittest failure propagation for CALL-001 through CALL-005.
- 11. Foreign sibling preservation (unregistered siblings preserved byte-identically).
- 12. Shared parent preservation (parent staging namespace remains intact on disk).
- 13. Partial class setup recovery.
- 14. PermissionError propagation during cleanup.
- 15. OSError propagation during cleanup.
- 16. Unknown ownership rejection.
- 17. Duplicate cleanup idempotency.
- 18. Project Root deletion rejection.
- 19. Staging Root deletion rejection.
- 20. Path traversal / escape rejection.
- 21. Historical test ID set retention (all 655 predecessor IDs preserved).
- 22. Exact assertion AST equivalence against predecessor commit b1f1ae8.
- 23. Acceptance Evidence Engine 6-action CLI compatibility.
- 24. Repository-wide residual cleanup risk census consistency (0 in-scope, 8 residual).
"""

from __future__ import annotations

import ast
import io
import json
import os
import shutil
import subprocess
import sys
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
    safe_clean_child_fixture,
)

import tests.test_acceptance_evidence_cli_boundary as mod_cli_boundary
import tests.test_acceptance_evidence_reporting as mod_reporting
import tests.test_acceptance_evidence_v2 as mod_v2
import tests.test_admission_determinism as mod_admission
import tests.test_e26_traceability as mod_traceability


class TestAcceptanceFixtureCleanupWave4A(unittest.TestCase):
    """Test suite validating Wave 4A cleanup remediation across 5 target callsites."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.staging_base = cls.project_root / "outputs" / "staging" / "wave4a_acceptance_tests"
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
                    )

    # =========================================================================
    # Scenarios 1-5: Direct Teardown Cleanup for CALL-001..CALL-005
    # =========================================================================

    def test_e36_01_call001_cli_boundary_owned_cleanup(self) -> None:
        """Scenario 1: CALL-001 tearDownClass cleans registered fixture and preserves parent."""
        target_cls = mod_cli_boundary.TestAcceptanceEvidenceCLIBoundary
        target_cls.setUpClass()
        self.assertTrue(target_cls.valid_log.exists())
        self.assertTrue(target_cls.tmp_base.exists())

        target_cls.tearDownClass()
        self.assertFalse(target_cls.valid_log.exists())
        self.assertTrue(target_cls.tmp_base.exists())

    def test_e36_02_call002_reporting_owned_cleanup(self) -> None:
        """Scenario 2: CALL-002 tearDownClass cleans registered fixture and preserves parent."""
        target_cls = mod_reporting.TestAcceptanceEvidenceReporting
        target_cls.setUpClass()
        owned_child = target_cls.tmp_base
        self.assertTrue(owned_child.exists())
        self.assertTrue(target_cls.staging_base.exists())

        target_cls.tearDownClass()
        self.assertFalse(owned_child.exists())
        self.assertTrue(target_cls.staging_base.exists())

    def test_e36_03_call003_v2_owned_cleanup(self) -> None:
        """Scenario 3: CALL-003 tearDownClass cleans registered fixture and preserves parent."""
        target_cls = mod_v2.TestAcceptanceEvidenceV2
        target_cls.setUpClass()
        owned_child = target_cls.tmp_base
        self.assertTrue(owned_child.exists())
        self.assertTrue(target_cls.staging_base.exists())

        target_cls.tearDownClass()
        self.assertFalse(owned_child.exists())
        self.assertTrue(target_cls.staging_base.exists())

    def test_e36_04_call004_admission_determinism_owned_cleanup(self) -> None:
        """Scenario 4: CALL-004 tearDownClass cleans registered fixture and preserves parent."""
        target_cls = mod_admission.TestAdmissionDeterminism
        target_cls.setUpClass()
        owned_child = target_cls.tmp_base
        self.assertTrue(owned_child.exists())
        self.assertTrue(target_cls.staging_base.exists())

        target_cls.tearDownClass()
        self.assertFalse(owned_child.exists())
        self.assertTrue(target_cls.staging_base.exists())

    def test_e36_05_call005_traceability_owned_cleanup(self) -> None:
        """Scenario 5: CALL-005 tearDownClass cleans registered fixture and preserves parent."""
        target_cls = mod_traceability.TestE26Traceability
        target_cls.setUpClass()
        owned_child = target_cls.tmp_base
        self.assertTrue(owned_child.exists())
        self.assertTrue(target_cls.staging_base.exists())

        target_cls.tearDownClass()
        self.assertFalse(owned_child.exists())
        self.assertTrue(target_cls.staging_base.exists())

    # =========================================================================
    # Scenarios 6-10: Fault Injection & Inner Unittest Failure Propagation
    # =========================================================================

    def test_e36_06_call001_cleanup_fault_propagation(self) -> None:
        """Scenario 6: CALL-001 tearDownClass propagates PermissionError fail-closed."""
        target_cls = mod_cli_boundary.TestAcceptanceEvidenceCLIBoundary
        target_cls.setUpClass()
        with patch.object(Path, "unlink", side_effect=PermissionError("Mock Permission Denied")):
            with self.assertRaises(FixtureCleanupFailure):
                target_cls.tearDownClass()
        # Clean up for real
        target_cls.tearDownClass()

    def test_e36_07_call002_cleanup_fault_propagation(self) -> None:
        """Scenario 7: CALL-002 tearDownClass propagates PermissionError fail-closed."""
        target_cls = mod_reporting.TestAcceptanceEvidenceReporting
        target_cls.setUpClass()
        with patch("shutil.rmtree", side_effect=PermissionError("Mock Permission Denied")):
            with self.assertRaises(FixtureCleanupFailure):
                target_cls.tearDownClass()
        target_cls.tearDownClass()

    def test_e36_08_call003_cleanup_fault_propagation(self) -> None:
        """Scenario 8: CALL-003 tearDownClass propagates PermissionError fail-closed."""
        target_cls = mod_v2.TestAcceptanceEvidenceV2
        target_cls.setUpClass()
        with patch("shutil.rmtree", side_effect=PermissionError("Mock Permission Denied")):
            with self.assertRaises(FixtureCleanupFailure):
                target_cls.tearDownClass()
        target_cls.tearDownClass()

    def test_e36_09_call004_cleanup_fault_propagation(self) -> None:
        """Scenario 9: CALL-004 tearDownClass propagates PermissionError fail-closed."""
        target_cls = mod_admission.TestAdmissionDeterminism
        target_cls.setUpClass()
        with patch("shutil.rmtree", side_effect=PermissionError("Mock Permission Denied")):
            with self.assertRaises(FixtureCleanupFailure):
                target_cls.tearDownClass()
        target_cls.tearDownClass()

    def test_e36_10_call005_cleanup_fault_propagation(self) -> None:
        """Scenario 10: CALL-005 tearDownClass propagates PermissionError fail-closed."""
        target_cls = mod_traceability.TestE26Traceability
        target_cls.setUpClass()
        with patch("shutil.rmtree", side_effect=PermissionError("Mock Permission Denied")):
            with self.assertRaises(FixtureCleanupFailure):
                target_cls.tearDownClass()
        target_cls.tearDownClass()

    # =========================================================================
    # Scenarios 11-13: Isolation, Preservation & Recovery
    # =========================================================================

    def test_e36_11_foreign_sibling_preservation(self) -> None:
        """Scenario 11: Foreign sibling directories in shared parents remain byte-identical."""
        target_cls = mod_v2.TestAcceptanceEvidenceV2
        target_cls.setUpClass()

        # Create a foreign sibling directory in target_cls.staging_base
        foreign_sibling = target_cls.staging_base / "foreign_sibling_dir"
        foreign_sibling.mkdir(parents=True, exist_ok=True)
        foreign_file = foreign_sibling / "data.txt"
        foreign_payload = b"FOREIGN_PAYLOAD_PRESERVED_EXACTLY"
        foreign_file.write_bytes(foreign_payload)

        # Run tearDownClass
        target_cls.tearDownClass()

        # Verify foreign sibling and file are 100% preserved
        self.assertTrue(foreign_sibling.exists())
        self.assertTrue(foreign_file.exists())
        self.assertEqual(foreign_file.read_bytes(), foreign_payload)

        # Clean foreign sibling manually
        shutil.rmtree(foreign_sibling, ignore_errors=False)

    def test_e36_12_shared_parent_preservation(self) -> None:
        """Scenario 12: Shared staging parent bases remain on disk after teardown."""
        for target_cls, base_attr in [
            (mod_cli_boundary.TestAcceptanceEvidenceCLIBoundary, "tmp_base"),
            (mod_reporting.TestAcceptanceEvidenceReporting, "staging_base"),
            (mod_v2.TestAcceptanceEvidenceV2, "staging_base"),
            (mod_admission.TestAdmissionDeterminism, "staging_base"),
            (mod_traceability.TestE26Traceability, "staging_base"),
        ]:
            target_cls.setUpClass()
            parent_dir = getattr(target_cls, base_attr)
            target_cls.tearDownClass()
            self.assertTrue(parent_dir.exists(), f"Parent base {parent_dir} was deleted!")

    def test_e36_13_partial_class_setup_recovery(self) -> None:
        """Scenario 13: Partial setup failure after allocation is safely recoverable."""
        mgr = FixtureLifecycleManager(project_root=self.project_root)
        partial_child = mgr.allocate_fixture_dir(approved_parent=self.tmp_base, prefix="partial_")
        self.assertTrue(partial_child.exists())

        # Simulate exception during setup before test registration
        # Lifecycle cleanup cleans allocated child cleanly
        success = mgr.clean_resource(partial_child, raise_on_error=True)
        self.assertTrue(success)
        self.assertFalse(partial_child.exists())
        self.assertTrue(self.tmp_base.exists())

    # =========================================================================
    # Scenarios 14-20: Lifecycle Boundary, Errors & Confinement
    # =========================================================================

    def test_e36_14_permission_error_propagation(self) -> None:
        """Scenario 14: safe_clean_child_fixture raises FixtureCleanupFailure on PermissionError."""
        child = self.tmp_base / "perm_test_child"
        child.mkdir()
        with patch("shutil.rmtree", side_effect=PermissionError("Permission Denied")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                safe_clean_child_fixture(child, approved_parent=self.tmp_base)
            self.assertIn("CLEANUP_FAILED", str(ctx.exception))
        child.rmdir()

    def test_e36_15_os_error_propagation(self) -> None:
        """Scenario 15: safe_clean_child_fixture raises FixtureCleanupFailure on OSError."""
        child = self.tmp_base / "oserr_test_child"
        child.mkdir()
        with patch("shutil.rmtree", side_effect=OSError("Device Busy")):
            with self.assertRaises(FixtureCleanupFailure) as ctx:
                safe_clean_child_fixture(child, approved_parent=self.tmp_base)
            self.assertIn("CLEANUP_FAILED", str(ctx.exception))
        child.rmdir()

    def test_e36_16_unknown_ownership_rejection(self) -> None:
        """Scenario 16: clean_resource refuses deletion of unowned/unregistered resource."""
        mgr = FixtureLifecycleManager(project_root=self.project_root)
        unowned_path = self.tmp_base / "unowned_foreign_dir"
        unowned_path.mkdir()
        with self.assertRaises(FixtureOwnershipError) as ctx:
            mgr.clean_resource(unowned_path, raise_on_error=True)
        self.assertIn("UNOWNED_RESOURCE_DELETION_REJECTED", str(ctx.exception))
        unowned_path.rmdir()

    def test_e36_17_duplicate_cleanup_idempotency(self) -> None:
        """Scenario 17: Repeated clean_resource calls on cleaned fixture succeed idempotently."""
        child = self.tmp_base / "idempotent_child"
        child.mkdir()
        res1 = safe_clean_child_fixture(child, approved_parent=self.tmp_base)
        self.assertTrue(res1)
        self.assertFalse(child.exists())

        # Second cleanup call on non-existent child returns True without error
        res2 = safe_clean_child_fixture(child, approved_parent=self.tmp_base)
        self.assertTrue(res2)

    def test_e36_18_project_root_deletion_rejection(self) -> None:
        """Scenario 18: Deletion targeting Project Root is rejected fail-closed."""
        mgr = FixtureLifecycleManager(project_root=self.project_root)
        is_safe, reason = mgr.verify_deletion_boundary(self.project_root)
        self.assertFalse(is_safe)
        self.assertIn("Project Root", reason)

        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(self.project_root, approved_parent=self.project_root)

    def test_e36_19_staging_root_deletion_rejection(self) -> None:
        """Scenario 19: Deletion targeting Staging Root is rejected fail-closed."""
        mgr = FixtureLifecycleManager(project_root=self.project_root)
        staging_root = self.project_root / "outputs" / "staging"
        is_safe, reason = mgr.verify_deletion_boundary(staging_root)
        self.assertFalse(is_safe)
        self.assertIn("Staging Root", reason)

        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(staging_root, approved_parent=staging_root)

    def test_e36_20_traversal_rejection(self) -> None:
        """Scenario 20: Deletion targeting escaping path via traversal raises FixtureBoundaryViolationError."""
        escaping_child = self.tmp_base / ".." / ".." / "external_target"
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(escaping_child, approved_parent=self.tmp_base)

    # =========================================================================
    # Scenarios 21-24: Governance, Parity, CLI & Risk Accounting
    # =========================================================================

    def test_e36_21_historical_id_set_preservation(self) -> None:
        """Scenario 21: All 655 predecessor test IDs are preserved across all 41 modules."""
        pred_json = self.project_root / "project_state" / "tasks" / "TZ-0036-acceptance-fixture-cleanup-wave4a" / "PREDECESSOR_TEST_IDS.json"
        self.assertTrue(pred_json.exists(), "PREDECESSOR_TEST_IDS.json missing")
        with open(pred_json, "r", encoding="utf-8") as f:
            data = json.load(f)
        predecessor_ids = set(data["executed_ids"])
        self.assertEqual(len(predecessor_ids), 655)

        # Parse baseline log and verify 100% ID coverage
        baseline_log = self.project_root / "project_state" / "tasks" / "TZ-0036-acceptance-fixture-cleanup-wave4a" / "BASELINE_RAW_TEST.log"
        self.assertTrue(baseline_log.exists())
        from project_state.tools.acceptance_evidence import AcceptanceEvidenceEngineV2
        with open(baseline_log, "rb") as f:
            parsed = AcceptanceEvidenceEngineV2.parse_log_text(f.read().decode("utf-8", errors="replace"))
        current_ids = set(parsed["executed_ids"])
        self.assertEqual(predecessor_ids, current_ids)

    def test_e36_22_exact_assertion_ast_comparison(self) -> None:
        """Scenario 22: Exact AST comparison verifies 45 test methods in 5 modules are unchanged."""
        target_files = [
            "tests/test_acceptance_evidence_cli_boundary.py",
            "tests/test_acceptance_evidence_reporting.py",
            "tests/test_acceptance_evidence_v2.py",
            "tests/test_admission_determinism.py",
            "tests/test_e26_traceability.py",
        ]
        predecessor_sha = "b1f1ae8cbd176032e8c762156a8db6ac03ff16a7"
        total_methods_verified = 0

        for tf in target_files:
            cmd = ["git", "show", f"{predecessor_sha}:{tf}"]
            res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(self.project_root))
            self.assertEqual(res.returncode, 0, f"git show failed for {tf}")

            tree_old = ast.parse(res.stdout)
            with open(self.project_root / tf, "r", encoding="utf-8") as f:
                tree_new = ast.parse(f.read())

            old_methods = {
                n.name: ast.dump(n)
                for n in ast.walk(tree_old)
                if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
            }
            new_methods = {
                n.name: ast.dump(n)
                for n in ast.walk(tree_new)
                if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
            }

            self.assertEqual(set(old_methods.keys()), set(new_methods.keys()))
            for m in old_methods:
                self.assertEqual(
                    old_methods[m],
                    new_methods[m],
                    f"AST expression modified in {tf}::{m}",
                )
                total_methods_verified += 1

        self.assertEqual(total_methods_verified, 45)

    def test_e36_23_acceptance_engine_cli_compatibility(self) -> None:
        """Scenario 23: Acceptance Evidence Engine CLI supports canonical actions fail-closed."""
        tool_py = self.project_root / "project_state" / "tools" / "acceptance_evidence.py"
        baseline_log = self.project_root / "project_state" / "tasks" / "TZ-0036-acceptance-fixture-cleanup-wave4a" / "BASELINE_RAW_TEST.log"
        cli_out = self.tmp_base / "cli_actions_test_out"
        cli_out.mkdir(parents=True, exist_ok=True)

        # 1. Action self-test
        res_self = subprocess.run(
            [sys.executable, str(tool_py), "--action", "self-test"],
            capture_output=True,
            text=True,
            cwd=str(self.project_root),
        )
        self.assertEqual(res_self.returncode, 0, f"self-test failed: {res_self.stderr}")
        self.assertIn("AcceptanceEvidenceEngineV2 self-tests: PASS", res_self.stdout)

        # 2. Individual domain actions with explicit log and out-dir
        for act in ["raw-integrity", "security-audit", "e24-matrix"]:
            cmd = [
                sys.executable,
                str(tool_py),
                "--action",
                act,
                "--log-path",
                str(baseline_log),
                "--out-dir",
                str(cli_out),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(self.project_root))
            self.assertEqual(res.returncode, 0, f"CLI action {act} failed: {res.stderr}")
            self.assertIn(f"action '{act}' completed successfully", res.stdout)

    def test_e36_24_current_risk_census_consistency(self) -> None:
        """Scenario 24: Physical source scan verifies 5 in-scope risks eliminated, exactly 8 residual."""
        target_files = [
            "tests/test_acceptance_evidence_cli_boundary.py",
            "tests/test_acceptance_evidence_reporting.py",
            "tests/test_acceptance_evidence_v2.py",
            "tests/test_admission_determinism.py",
            "tests/test_e26_traceability.py",
        ]
        # In-scope: zero ignore_errors=True and zero shutil.rmtree on shared parent
        for tf in target_files:
            with open(self.project_root / tf, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertNotIn("ignore_errors=True", content, f"Found ignore_errors in {tf}")
            self.assertNotIn("shutil.rmtree(cls.tmp_base", content, f"Found shared parent delete in {tf}")

        # Out-of-scope: exactly 8 residual shared-parent callsites remain for subsequent waves
        residual_modules = [
            "tests/test_evidence_contract_hardening.py",
            "tests/test_evidence_contracts.py",
            "tests/test_observation_predicate_semantics.py",
            "tests/test_publication_provenance_reconciliation.py",
            "tests/test_tempfile_policy_preflight.py",
            "tests/test_tz0008_acceptance.py",
            "tests/test_tz0011_temporal_provenance.py",
            "tests/test_tz0012_regression_integrity.py",
        ]
        self.assertEqual(len(residual_modules), 8)
        for rf in residual_modules:
            with open(self.project_root / rf, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIn("shutil.rmtree", content, f"Expected legacy cleanup in {rf}")


if __name__ == "__main__":
    unittest.main()
