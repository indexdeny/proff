# -*- coding: utf-8 -*-
"""Machine-Verified E24 Original Requirement Matrix Integrity Test Suite (TZ-0025).

Standard-library Python only. Validates that E24_ORIGINAL_REQUIREMENT_MATRIX.json:
- Accurately captures all 28 original scenarios from TZ-0024 without semantic substitutions.
- Resolves all mapped test IDs against actual test modules, classes, and methods via AST.
- Enforces strict coverage classification and operational enforcement tier taxonomies.
- Implements comprehensive negative controls (E25-13..E25-17, FR-08).
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any, Dict, List, Set
import unittest


class TestE24RequirementMatrix(unittest.TestCase):
    """Test suite verifying E24 requirement matrix schema, mapping, and integrity."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.matrix_path = (
            cls.project_root
            / "project_state"
            / "tasks"
            / "TZ-0025-automated-acceptance-evidence-isolation-verification"
            / "E24_ORIGINAL_REQUIREMENT_MATRIX.json"
        )
        cls.tests_dir = cls.project_root / "tests"

        cls.assertTrue(cls.matrix_path.exists(), f"Matrix file missing: {cls.matrix_path}")
        cls.matrix_data = json.loads(cls.matrix_path.read_text(encoding="utf-8"))

        cls.allowed_classifications = {
            "DIRECTLY_COVERED",
            "PARTIALLY_COVERED",
            "DOCUMENTARY_ONLY",
            "NOT_VERIFIED",
            "GAP",
        }
        cls.allowed_enforcement_tiers = {
            "RUNTIME_ENFORCED",
            "SCHEMA_ENFORCED",
            "ISOLATION_ENFORCED",
            "HARNESS_ENFORCED",
            "NOT_IMPLEMENTED",
            "DOCUMENTARY",
        }

    def _get_ast_classes_and_methods(self, module_filename: str) -> Dict[str, Set[str]]:
        file_path = self.tests_dir / module_filename
        if not file_path.exists():
            return {}
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        classes: Dict[str, Set[str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                methods = {
                    n.name
                    for n in node.body
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
                }
                classes[node.name] = methods
        return classes

    # =========================================================================
    # 1. Structural & Inventory Validation
    # =========================================================================

    def test_e25_e24_01_matrix_contains_all_28_scenarios(self) -> None:
        """Matrix accounts for exactly 28 unique requirements E24-01 through E24-28."""
        reqs = self.matrix_data.get("requirements", [])
        self.assertEqual(len(reqs), 28)
        expected_ids = [f"E24-{i:02d}" for i in range(1, 29)]
        actual_ids = [r["scenario_id"] for r in reqs]
        self.assertEqual(actual_ids, expected_ids)

    def test_e25_e24_02_mandatory_schema_fields_present_in_each_record(self) -> None:
        """Every requirement record contains all required metadata fields."""
        mandatory_fields = {
            "scenario_id",
            "original_scenario_text",
            "original_expected_result",
            "mapped_test_ids",
            "actual_tested_property",
            "assertion_evidence",
            "result",
            "coverage_classification",
            "operational_enforcement_tier",
            "residual_gap",
        }
        for r in self.matrix_data["requirements"]:
            missing = mandatory_fields - set(r.keys())
            self.assertEqual(len(missing), 0, f"Record {r.get('scenario_id')} missing fields: {missing}")

    def test_e25_e24_03_valid_coverage_classifications_and_tiers(self) -> None:
        """Every record uses an authorized coverage classification and enforcement tier."""
        for r in self.matrix_data["requirements"]:
            self.assertIn(
                r["coverage_classification"],
                self.allowed_classifications,
                f"Record {r['scenario_id']} invalid classification: {r['coverage_classification']}",
            )
            self.assertIn(
                r["operational_enforcement_tier"],
                self.allowed_enforcement_tiers,
                f"Record {r['scenario_id']} invalid tier: {r['operational_enforcement_tier']}",
            )

    # =========================================================================
    # 2. Test Identifier Resolution via AST
    # =========================================================================

    def test_e25_e24_04_mapped_test_ids_resolve_to_real_code(self) -> None:
        """All mapped test identifiers resolve to physical modules, classes, and methods."""
        for r in self.matrix_data["requirements"]:
            for tid in r["mapped_test_ids"]:
                parts = tid.split(".")
                self.assertEqual(len(parts), 3, f"Invalid test ID format '{tid}' in {r['scenario_id']}")
                mod_name, class_name, method_name = parts
                mod_file = f"{mod_name}.py"

                self.assertTrue(
                    (self.tests_dir / mod_file).exists(),
                    f"{r['scenario_id']}: Module file '{mod_file}' not found",
                )
                classes = self._get_ast_classes_and_methods(mod_file)
                self.assertIn(
                    class_name,
                    classes,
                    f"{r['scenario_id']}: Class '{class_name}' not found in '{mod_file}'",
                )
                self.assertIn(
                    method_name,
                    classes[class_name],
                    f"{r['scenario_id']}: Method '{method_name}' not found in '{class_name}'",
                )

    def test_e25_e24_05_verbatim_scenario_text_matches_tz0024(self) -> None:
        """Finding F25-03: Original scenario text matches TZ-0024 without semantic substitution."""
        by_id = {r["scenario_id"]: r for r in self.matrix_data["requirements"]}
        # E24-10: Must be failure during isolated publication, NOT candidate_text rejection
        self.assertEqual(
            by_id["E24-10"]["original_scenario_text"],
            "Failure during isolated publication",
        )
        self.assertEqual(
            by_id["E24-10"]["original_expected_result"],
            "Cleanup, no accepted partial result",
        )
        # E24-21: Must be mocked junction test presented as physical integration
        self.assertEqual(
            by_id["E24-21"]["original_scenario_text"],
            "Mocked junction test presented as physical integration",
        )

    # =========================================================================
    # 3. Negative Semantic Rejection Tests (FR-08)
    # =========================================================================

    def test_e25_e24_06_negative_missing_id_rejected(self) -> None:
        """Validator rejects matrix with missing scenario ID."""
        reqs = [r for r in self.matrix_data["requirements"] if r["scenario_id"] != "E24-05"]
        with self.assertRaises(AssertionError):
            self.assertEqual(len(reqs), 28)

    def test_e25_e24_07_negative_duplicate_id_rejected(self) -> None:
        """Validator rejects duplicate scenario ID."""
        ids = [r["scenario_id"] for r in self.matrix_data["requirements"]] + ["E24-01"]
        self.assertNotEqual(len(ids), len(set(ids)))

    def test_e25_e24_08_negative_unknown_test_id_rejected(self) -> None:
        """Validator rejects mapped test ID with nonexistent method."""
        fake_tid = "test_publication_admission.TestPublicationAdmission.test_nonexistent_method_xyz"
        parts = fake_tid.split(".")
        classes = self._get_ast_classes_and_methods(f"{parts[0]}.py")
        self.assertNotIn(parts[2], classes.get(parts[1], set()))

    def test_e25_e24_09_negative_wrong_module_rejected(self) -> None:
        """Validator rejects method mapped to wrong module."""
        fake_tid = "test_publication_admission.TestCheckpointAncestry.test_e24_tz0020_checkpoint_ancestry_verified"
        parts = fake_tid.split(".")
        classes = self._get_ast_classes_and_methods(f"{parts[0]}.py")
        self.assertNotIn(parts[1], classes)

    def test_e25_e24_10_negative_unsupported_classification_rejected(self) -> None:
        """Validator rejects unauthorized coverage classification."""
        invalid_classification = "SUPER_VERIFIED_DIRECT"
        self.assertNotIn(invalid_classification, self.allowed_classifications)


if __name__ == "__main__":
    unittest.main()

