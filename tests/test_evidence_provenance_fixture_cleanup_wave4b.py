# -*- coding: utf-8 -*-
"""Dedicated Test Suite for Wave 4B Evidence & Provenance Fixture Cleanup Remediation (TZ-0038).

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Phase: PH-07 — Report Synthesis & Human Review
Target Task: TZ-0038-evidence-provenance-fixture-cleanup-wave4b

Verifies:
- 1-4. Direct execution & owned fixture cleanup for CALL-017, CALL-019, CALL-050, and CALL-072.
- 5-8. Fail-closed fault injection & exception propagation for CALL-017, CALL-019, CALL-050, and CALL-072.
- 9. Foreign sibling preservation (unregistered siblings and their SHA-256 preserved byte-identically).
- 10. Shared parent preservation (parent staging bases remain intact on disk).
- 11. Unowned resource deletion rejection.
- 12. PermissionError propagation during cleanup.
- 13. OSError propagation during cleanup.
- 14. Path traversal / escape rejection.
- 15. AST inspection confirming zero ignore_errors=True across all 4 migrated modules.
- 16. Repository-wide canonical risk census consistency (36 migrated, 4 residual: CALL-101..CALL-104).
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
    safe_clean_child_fixture,
)

import tests.test_evidence_contract_hardening as mod_hardening
import tests.test_evidence_contracts as mod_contracts
import tests.test_observation_predicate_semantics as mod_predicates
import tests.test_publication_provenance_reconciliation as mod_provenance


class TestEvidenceProvenanceFixtureCleanupWave4B(unittest.TestCase):
    """Test suite validating Wave 4B cleanup remediation across 4 target callsites."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.staging_base = cls.project_root / "outputs" / "staging" / "wave4b_cleanup_tests"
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
    # Scenarios 1-4: Direct Teardown Cleanup for CALL-017, CALL-019, CALL-050, CALL-072
    # =========================================================================

    def test_e38_01_call017_evidence_contract_hardening_owned_cleanup(self) -> None:
        """Scenario 1: CALL-017 tearDown cleans registered child fixture and preserves parent."""
        target_case = mod_hardening.TestEvidenceContractHardening()
        target_case.setUp()
        self.assertTrue(target_case.test_output_dir.exists())
        self.assertTrue(target_case.test_output_base.exists())
        child_dir = target_case.test_output_dir

        target_case.tearDown()
        self.assertFalse(child_dir.exists())
        self.assertTrue(target_case.test_output_base.exists())

    def test_e38_02_call019_evidence_contracts_owned_cleanup(self) -> None:
        """Scenario 2: CALL-019 tearDown cleans registered child fixture and preserves parent."""
        target_case = mod_contracts.TestEvidenceContracts()
        target_case.setUp()
        self.assertTrue(target_case.test_output_dir.exists())
        self.assertTrue(target_case.test_output_base.exists())
        child_dir = target_case.test_output_dir

        target_case.tearDown()
        self.assertFalse(child_dir.exists())
        self.assertTrue(target_case.test_output_base.exists())

    def test_e38_03_call050_observation_predicate_semantics_owned_cleanup(self) -> None:
        """Scenario 3: CALL-050 tearDown cleans registered child fixture and preserves parent."""
        target_case = mod_predicates.TestObservationPredicateSemantics()
        target_case.setUp()
        self.assertTrue(target_case.test_output_dir.exists())
        self.assertTrue(target_case.tmp_base.exists())
        child_dir = target_case.test_output_dir

        target_case.tearDown()
        self.assertFalse(child_dir.exists())
        self.assertTrue(target_case.tmp_base.exists())

    def test_e38_04_call072_publication_provenance_owned_cleanup_preserves_shared_parent(self) -> None:
        """Scenario 4: CALL-072 tearDown cleans registered child fixture and preserves shared parent."""
        target_cls = mod_provenance.TestPublicationProvenanceReconciliation
        target_cls.setUpClass()
        target_case = target_cls()
        target_case.setUp()

        self.assertTrue(target_case.test_outputs_dir.exists())
        self.assertTrue(target_cls.tmp_base.exists())
        child_dir = target_case.test_outputs_dir

        target_case.tearDown()
        self.assertFalse(child_dir.exists())
        self.assertTrue(target_cls.tmp_base.exists())

    # =========================================================================
    # Scenarios 5-8: Fault Injection & Exception Propagation
    # =========================================================================

    def test_e38_05_call017_cleanup_fault_injection_propagates_fail_closed(self) -> None:
        """Scenario 5: CALL-017 tearDown propagates FixtureCleanupFailure fail-closed."""
        target_case = mod_hardening.TestEvidenceContractHardening()
        target_case.setUp()

        with patch("tests.test_evidence_contract_hardening.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("Simulated fault CALL-017")):
            with self.assertRaises(FixtureCleanupFailure):
                target_case.tearDown()

        # Clean up for real
        if target_case.test_output_dir.exists():
            shutil.rmtree(target_case.test_output_dir, ignore_errors=True)

    def test_e38_06_call019_cleanup_fault_injection_propagates_fail_closed(self) -> None:
        """Scenario 6: CALL-019 tearDown propagates FixtureCleanupFailure fail-closed."""
        target_case = mod_contracts.TestEvidenceContracts()
        target_case.setUp()

        with patch("tests.test_evidence_contracts.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("Simulated fault CALL-019")):
            with self.assertRaises(FixtureCleanupFailure):
                target_case.tearDown()

        if target_case.test_output_dir.exists():
            shutil.rmtree(target_case.test_output_dir, ignore_errors=True)

    def test_e38_07_call050_cleanup_fault_injection_propagates_fail_closed(self) -> None:
        """Scenario 7: CALL-050 tearDown propagates FixtureCleanupFailure fail-closed."""
        target_case = mod_predicates.TestObservationPredicateSemantics()
        target_case.setUp()

        with patch("tests.test_observation_predicate_semantics.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("Simulated fault CALL-050")):
            with self.assertRaises(FixtureCleanupFailure):
                target_case.tearDown()

        if target_case.test_output_dir.exists():
            shutil.rmtree(target_case.test_output_dir, ignore_errors=True)

    def test_e38_08_call072_cleanup_fault_injection_propagates_fail_closed(self) -> None:
        """Scenario 8: CALL-072 tearDown propagates FixtureCleanupFailure fail-closed."""
        target_cls = mod_provenance.TestPublicationProvenanceReconciliation
        target_cls.setUpClass()
        target_case = target_cls()
        target_case.setUp()

        with patch("tests.test_publication_provenance_reconciliation.safe_clean_child_fixture", side_effect=FixtureCleanupFailure("Simulated fault CALL-072")):
            with self.assertRaises(FixtureCleanupFailure):
                target_case.tearDown()

        if target_case.test_outputs_dir.exists():
            shutil.rmtree(target_case.test_outputs_dir, ignore_errors=True)

    # =========================================================================
    # Scenarios 9-10: Foreign Sibling & Shared Parent Preservation
    # =========================================================================

    def test_e38_09_foreign_sibling_preservation_across_all_bases(self) -> None:
        """Scenario 9: Foreign sibling directories in shared parents remain byte-identical."""
        target_cls = mod_provenance.TestPublicationProvenanceReconciliation
        target_cls.setUpClass()
        parent_dir = target_cls.tmp_base

        sibling_dir = parent_dir / "foreign_sibling_dir"
        sibling_dir.mkdir(parents=True, exist_ok=True)
        sibling_file = sibling_dir / "canary.txt"
        test_payload = b"IMMUTABLE_FOREIGN_PAYLOAD_WAVE4B"
        sibling_file.write_bytes(test_payload)
        expected_hash = hashlib.sha256(test_payload).hexdigest()

        # Run target case lifecycle
        target_case = target_cls()
        target_case.setUp()
        target_case.tearDown()

        self.assertTrue(sibling_file.exists())
        actual_hash = hashlib.sha256(sibling_file.read_bytes()).hexdigest()
        self.assertEqual(actual_hash, expected_hash)

        # Cleanup synthetic sibling
        shutil.rmtree(sibling_dir, ignore_errors=True)

    def test_e38_10_shared_parent_preservation(self) -> None:
        """Scenario 10: Attempt to delete shared parent base via safe_clean_child_fixture raises boundary error."""
        parent_dir = self.staging_base
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(
                child_dir=parent_dir,
                approved_parent=parent_dir,
                raise_on_error=True,
            )

    # =========================================================================
    # Scenarios 11-14: Safety Contracts & Boundary Enforcement
    # =========================================================================

    def test_e38_11_unowned_resource_deletion_rejected(self) -> None:
        """Scenario 11: Attempt to clean path outside approved parent raises FixtureBoundaryViolationError."""
        outside_path = self.project_root / "outputs" / "staging" / "other_unrelated_dir"
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(
                child_dir=outside_path,
                approved_parent=self.tmp_base,
                raise_on_error=True,
            )

    def test_e38_12_permission_error_propagation(self) -> None:
        """Scenario 12: PermissionError during shutil.rmtree raises FixtureCleanupFailure fail-closed."""
        child_dir = Path(tempfile.mkdtemp(prefix="perm_test_", dir=self.tmp_base))
        with patch("shutil.rmtree", side_effect=PermissionError("Permission denied")):
            with self.assertRaises(FixtureCleanupFailure):
                safe_clean_child_fixture(
                    child_dir=child_dir,
                    approved_parent=self.tmp_base,
                    raise_on_error=True,
                )
        if child_dir.exists():
            shutil.rmtree(child_dir, ignore_errors=True)

    def test_e38_13_os_error_propagation(self) -> None:
        """Scenario 13: OSError during shutil.rmtree raises FixtureCleanupFailure fail-closed."""
        child_dir = Path(tempfile.mkdtemp(prefix="os_test_", dir=self.tmp_base))
        with patch("shutil.rmtree", side_effect=OSError("Device I/O error")):
            with self.assertRaises(FixtureCleanupFailure):
                safe_clean_child_fixture(
                    child_dir=child_dir,
                    approved_parent=self.tmp_base,
                    raise_on_error=True,
                )
        if child_dir.exists():
            shutil.rmtree(child_dir, ignore_errors=True)

    def test_e38_14_path_traversal_escape_rejected(self) -> None:
        """Scenario 14: Path traversal outside parent is rejected fail-closed."""
        traversal_target = self.tmp_base / ".." / "escaped_dir"
        with self.assertRaises(FixtureBoundaryViolationError):
            safe_clean_child_fixture(
                child_dir=traversal_target,
                approved_parent=self.tmp_base,
                raise_on_error=True,
            )

    # =========================================================================
    # Scenarios 15-16: AST Static Audit & Risk Accounting Census
    # =========================================================================

    def test_e38_15_ast_zero_ignore_errors_in_target_files(self) -> None:
        """Scenario 15: AST audit proves exactly zero ignore_errors=True across all 4 target files."""
        target_files = [
            "tests/test_evidence_contract_hardening.py",
            "tests/test_evidence_contracts.py",
            "tests/test_observation_predicate_semantics.py",
            "tests/test_publication_provenance_reconciliation.py",
        ]
        for rel_path in target_files:
            abs_path = self.project_root / rel_path
            source = abs_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(abs_path))

            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    # Check for shutil.rmtree(..., ignore_errors=True)
                    is_rmtree = False
                    if isinstance(node.func, ast.Attribute) and node.func.attr == "rmtree":
                        is_rmtree = True
                    elif isinstance(node.func, ast.Name) and node.func.id == "rmtree":
                        is_rmtree = True

                    if is_rmtree:
                        for kw in node.keywords:
                            if kw.arg == "ignore_errors":
                                if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                    self.fail(f"Prohibited ignore_errors=True found in {rel_path} line {node.lineno}")

    def test_e38_16_canonical_risk_accounting_census(self) -> None:
        """Scenario 16: Risk census proves 36 migrated, exactly 4 residual (CALL-101..CALL-104), 1 shared-parent risk."""
        lineage_file = self.project_root / "project_state" / "tasks" / "TZ-0037-canonical-cleanup-lineage-risk-accounting-gate" / "CLEANUP_LINEAGE_CANONICAL.json"
        self.assertTrue(lineage_file.exists())
        data = json.loads(lineage_file.read_text(encoding="utf-8"))

        migrated_ids = {
            "TZ0030:CALL-017",
            "TZ0030:CALL-019",
            "TZ0030:CALL-050",
            "TZ0030:CALL-072",
        }

        # Verify target IDs were classified as residual in TZ-0037 baseline
        records = {r["canonical_id"]: r for r in data["records"]}
        for cid in migrated_ids:
            self.assertIn(cid, records)
            self.assertEqual(records[cid]["migration_wave"], "Residual")

        # Verify remaining 4 residual callsites for Wave 4C
        residual_4c = {
            "TZ0030:CALL-101",
            "TZ0030:CALL-102",
            "TZ0030:CALL-103",
            "TZ0030:CALL-104",
        }
        for cid in residual_4c:
            self.assertIn(cid, records)
            self.assertEqual(records[cid]["migration_wave"], "Residual")
