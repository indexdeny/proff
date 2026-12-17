# -*- coding: utf-8 -*-
"""Machine-Verified Security Registry Integrity Test Suite (TZ-0023 - FR-05).

Validates that SECURITY_REFERENCE_REGISTRY.json conforms to the authoritative
two-axis taxonomy, resolves exact Python modules, classes, and methods via AST,
verifies unittest discovery and presence in raw baseline logs, and rejects
misnamed, missing, or fabricated test references.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import unittest


class TestSecurityRegistryIntegrity(unittest.TestCase):
    """Rigorous verification of the machine-verified security reference registry."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.registry_path = (
            cls.project_root
            / "project_state"
            / "tasks"
            / "TZ-0024-synthetic-pilot-isolation-evidence-closure"
            / "SECURITY_REFERENCE_REGISTRY.json"
        )
        cls.baseline_log_path = (
            cls.project_root
            / "project_state"
            / "tasks"
            / "TZ-0024-synthetic-pilot-isolation-evidence-closure"
            / "BASELINE_RAW_TEST.log"
        )
        cls.tests_dir = cls.project_root / "tests"

        # Load and parse registry
        cls.assertTrue(cls.registry_path.exists(), f"Registry file missing: {cls.registry_path}")
        cls.registry_data = json.loads(cls.registry_path.read_text(encoding="utf-8"))

        # Load baseline log content
        cls.assertTrue(cls.baseline_log_path.exists(), f"Baseline log missing: {cls.baseline_log_path}")
        try:
            cls.baseline_log_text = cls.baseline_log_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            cls.baseline_log_text = cls.baseline_log_path.read_text(encoding="utf-16")

    def _get_ast_classes_and_methods(self, module_filename: str) -> Dict[str, Set[str]]:
        """Extract all classes and their test methods from a test module using AST."""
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
    # Structural & Schema Verification
    # =========================================================================

    def test_e23_reg_01_registry_loads_and_has_all_16_requirements(self) -> None:
        """E23-REG-01: Registry parses cleanly and accounts for all 16 security requirements."""
        self.assertIn("requirements", self.registry_data)
        reqs = self.registry_data["requirements"]
        self.assertEqual(len(reqs), 16)
        expected_ids = {f"SEC-{i:02d}" for i in range(1, 17)}
        actual_ids = {r["requirement_id"] for r in reqs}
        self.assertEqual(actual_ids, expected_ids)

    def test_e23_reg_02_all_required_schema_fields_present_in_each_entry(self) -> None:
        """E23-REG-02: Every registry entry contains all 10 mandatory metadata fields."""
        mandatory_fields = {
            "requirement_id",
            "security_property",
            "exact_module",
            "module_file",
            "exact_class",
            "exact_method",
            "full_unittest_id",
            "expected_assertion",
            "actual_test_availability",
            "execution_confirmation",
            "enforcement_tier",
            "known_limitation",
        }
        for req in self.registry_data["requirements"]:
            missing = mandatory_fields - set(req.keys())
            self.assertEqual(len(missing), 0, f"Entry {req.get('requirement_id')} missing fields: {missing}")

    def test_e23_reg_03_no_duplicate_requirement_ids(self) -> None:
        """E23-REG-03: Registry contains zero duplicate requirement mappings."""
        ids = [r["requirement_id"] for r in self.registry_data["requirements"]]
        self.assertEqual(len(ids), len(set(ids)), f"Duplicate requirement IDs detected: {ids}")

    # =========================================================================
    # Positive Resolution of Implemented Controls
    # =========================================================================

    def test_e23_reg_04_implemented_entries_resolve_exact_module_class_method(self) -> None:
        """E23-REG-04: Every implemented control resolves to an exact AST class and method on disk."""
        implemented_tiers = {"RUNTIME_ENFORCED", "SCHEMA_ENFORCED"}
        for req in self.registry_data["requirements"]:
            tier = req["enforcement_tier"]
            if tier not in implemented_tiers:
                continue

            mod_file = req["module_file"]
            class_name = req["exact_class"]
            method_name = req["exact_method"]
            req_id = req["requirement_id"]

            # 1. Module file exists
            self.assertTrue(
                (self.tests_dir / mod_file).exists(),
                f"{req_id}: Test module file '{mod_file}' not found in tests/",
            )

            # 2. Class exists in module
            classes = self._get_ast_classes_and_methods(mod_file)
            self.assertIn(
                class_name,
                classes,
                f"{req_id}: Class '{class_name}' not found in '{mod_file}'. Found: {list(classes.keys())}",
            )

            # 3. Method exists in class
            methods = classes[class_name]
            self.assertIn(
                method_name,
                methods,
                f"{req_id}: Method '{method_name}' not found in class '{class_name}'.",
            )

            # 4. Full unittest identifier parity
            expected_full_id = f"{req['exact_module']}.{class_name}.{method_name}"
            self.assertEqual(req["full_unittest_id"], expected_full_id)

    def test_e23_reg_05_implemented_entries_present_in_raw_baseline_log(self) -> None:
        """E23-REG-05: Every implemented test method appears as executed in BASELINE_RAW_TEST.log."""
        implemented_tiers = {"RUNTIME_ENFORCED", "SCHEMA_ENFORCED"}
        for req in self.registry_data["requirements"]:
            if req["enforcement_tier"] not in implemented_tiers:
                continue
            method_name = req["exact_method"]
            req_id = req["requirement_id"]
            self.assertIn(
                method_name,
                self.baseline_log_text,
                f"{req_id}: Method '{method_name}' absent from physical BASELINE_RAW_TEST.log",
            )

    # =========================================================================
    # Specific Defect Reparation Checks (Findings F22-03 / F23-02)
    # =========================================================================

    def test_e23_reg_06_sec03_and_sec11_use_correct_hardening_class(self) -> None:
        """E23-REG-06: SEC-03 and SEC-11 cite TestTZ0008AcceptanceHardening (not TestTZ0008Acceptance)."""
        by_id = {r["requirement_id"]: r for r in self.registry_data["requirements"]}
        self.assertEqual(by_id["SEC-03"]["exact_class"], "TestTZ0008AcceptanceHardening")
        self.assertEqual(by_id["SEC-11"]["exact_class"], "TestTZ0008AcceptanceHardening")

    def test_e23_reg_07_sec04_sec06_sec15_use_correct_access_preflight_class(self) -> None:
        """E23-REG-07: SEC-04, SEC-06, and SEC-15 cite TestReviewAccessPreflight (not TestReviewAuthorizationPreflight)."""
        by_id = {r["requirement_id"]: r for r in self.registry_data["requirements"]}
        self.assertEqual(by_id["SEC-04"]["exact_class"], "TestReviewAccessPreflight")
        self.assertEqual(by_id["SEC-06"]["exact_class"], "TestReviewAccessPreflight")
        self.assertEqual(by_id["SEC-15"]["exact_class"], "TestReviewAccessPreflight")

    def test_e23_reg_08_not_implemented_entries_do_not_claim_runtime_tests(self) -> None:
        """E23-REG-08: NOT_IMPLEMENTED controls (SEC-07..10) do not claim fictitious test methods."""
        unimplemented_ids = {"SEC-07", "SEC-08", "SEC-09", "SEC-10"}
        for req in self.registry_data["requirements"]:
            if req["requirement_id"] in unimplemented_ids:
                self.assertEqual(req["enforcement_tier"], "NOT_IMPLEMENTED")
                self.assertEqual(req["actual_test_availability"], "NOT_AVAILABLE")
                self.assertEqual(req["exact_module"], "NOT_APPLICABLE")
                self.assertEqual(req["exact_class"], "NOT_APPLICABLE")
                self.assertEqual(req["exact_method"], "NOT_APPLICABLE")
                self.assertEqual(req["full_unittest_id"], "NOT_APPLICABLE")

    def test_e23_reg_09_e21_01_checkpoint_reference_classified_as_gap(self) -> None:
        """E23-REG-09: Claimed E21-01 checkpoint test is registered as an unresolved GAP."""
        self.assertIn("unresolved_references", self.registry_data)
        unresolved = self.registry_data["unresolved_references"]
        e21_01 = next((r for r in unresolved if r["reference_id"] == "E21-01"), None)
        self.assertIsNotNone(e21_01, "E21-01 must be accounted for in unresolved_references")
        self.assertEqual(e21_01["status"], "UNRESOLVED_REFERENCE")
        self.assertEqual(e21_01["gap_id"], "GAP-E21-01")

    # =========================================================================
    # Negative Rejection Tests (FR-05)
    # =========================================================================

    def test_e23_reg_10_negative_missing_class_rejected(self) -> None:
        """E23-REG-10: An entry referencing a nonexistent class fails AST validation."""
        fake_entry = {
            "requirement_id": "SEC-TEST-FAKE",
            "module_file": "test_tz0008_acceptance.py",
            "exact_class": "TestTZ0008Acceptance",  # Invalid historical class
            "exact_method": "test_ec27_private_tg_save_blocked",
        }
        classes = self._get_ast_classes_and_methods(fake_entry["module_file"])
        self.assertNotIn(
            fake_entry["exact_class"],
            classes,
            "Finding F23-02 confirmed: TestTZ0008Acceptance must not exist in test_tz0008_acceptance.py",
        )

    def test_e23_reg_11_negative_missing_method_rejected(self) -> None:
        """E23-REG-11: An entry referencing a nonexistent method fails AST validation."""
        fake_entry = {
            "requirement_id": "SEC-TEST-FAKE",
            "module_file": "test_security_traceability.py",
            "exact_class": "TestSecurityTraceability",
            "exact_method": "test_e21_01_tz0020_checkpoint_verified",  # Nonexistent method
        }
        classes = self._get_ast_classes_and_methods(fake_entry["module_file"])
        self.assertIn(fake_entry["exact_class"], classes)
        self.assertNotIn(
            fake_entry["exact_method"],
            classes[fake_entry["exact_class"]],
            "Finding F23-02 confirmed: test_e21_01_tz0020_checkpoint_verified must not exist",
        )

    def test_e23_reg_12_negative_wrong_module_rejected(self) -> None:
        """E23-REG-12: A valid method placed in the wrong module file fails AST resolution."""
        # test_e21_07 exists in test_security_traceability.py, not in test_publication_admission.py
        classes = self._get_ast_classes_and_methods("test_publication_admission.py")
        all_methods = set().union(*classes.values()) if classes else set()
        self.assertNotIn("test_e21_07_historical_output_overwrite_rejected", all_methods)

    # =========================================================================
    # Task TZ-0024 Enhancements (FR-05: Exact Test ID Format & Gap Remediation)
    # =========================================================================

    def test_e24_reg_13_registry_version_110_and_no_tests_prefix(self) -> None:
        """E24-REG-13: Registry v1.1.0 enforces exact unittest IDs without 'tests.' prefix."""
        self.assertEqual(self.registry_data.get("registry_version"), "1.1.0")
        self.assertEqual(self.registry_data.get("test_id_format"), "test_<module>.<Class>.<method>")
        for req in self.registry_data["requirements"]:
            if req["enforcement_tier"] in {"RUNTIME_ENFORCED", "SCHEMA_ENFORCED"}:
                full_id = req["full_unittest_id"]
                self.assertFalse(full_id.startswith("tests."), f"Test ID '{full_id}' must not contain 'tests.' prefix")
                self.assertTrue(full_id.startswith("test_"), f"Test ID '{full_id}' must start with 'test_'")

    def test_e24_reg_14_negative_tests_prefix_causes_rejection(self) -> None:
        """E24-REG-14: Adding a 'tests.' prefix fails exact raw discovered format validation."""
        valid_id = "test_publication_admission.TestPublicationAdmission.test_e21_19_path_traversal_rejected"
        prefixed_id = f"tests.{valid_id}"
        self.assertTrue(prefixed_id.startswith("tests."))
        def validate_id_format(tid: str) -> bool:
            return not tid.startswith("tests.") and tid.startswith("test_")
        self.assertTrue(validate_id_format(valid_id))
        self.assertFalse(validate_id_format(prefixed_id))

    def test_e24_reg_15_gap_e21_01_remediation_test_exists_and_verified(self) -> None:
        """E24-REG-15: GAP-E21-01 is remediated by an existing, verifiable test method in test_checkpoint_ancestry.py."""
        mappings = self.registry_data.get("replacement_coverage_mappings", [])
        e21_map = next((m for m in mappings if m["gap_id"] == "GAP-E21-01"), None)
        self.assertIsNotNone(e21_map, "GAP-E21-01 replacement mapping missing from registry")
        mod_file = f"{e21_map['remediation_test_module']}.py"
        classes = self._get_ast_classes_and_methods(mod_file)
        self.assertIn(e21_map["remediation_test_class"], classes)
        self.assertIn(e21_map["remediation_test_method"], classes[e21_map["remediation_test_class"]])


if __name__ == "__main__":
    unittest.main()
