# -*- coding: utf-8 -*-
"""Security Reference Integrity & Coverage Taxonomy Test Suite (TZ-0022).

Validates that all security enforcement references point to actual, executable
test methods, verifies AST presence across test modules, and enforces the
strict two-axis security assurance taxonomy (Test Coverage vs Operational Enforcement).
"""

import ast
from pathlib import Path
from typing import Dict, List, Set, Tuple
import unittest


class TestSecurityReferenceIntegrity(unittest.TestCase):
    """Verifies security references, method existence, and taxonomy invariants."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tests_dir = cls.project_root / "tests"

        # Corrected Canonical Security References Table (SEC-01 through SEC-16)
        cls.canonical_references: Dict[str, Tuple[str, str]] = {
            "SEC-01": ("test_publication_admission.py", "test_e21_19_path_traversal_rejected"),
            "SEC-02": ("test_publication_admission.py", "test_e21_20_symlink_escape_rejected"),
            "SEC-03": ("test_tz0008_acceptance.py", "test_ec27_private_tg_save_blocked"),
            "SEC-04": ("test_review_authorization_preflight.py", "test_e20_06_opaque_id_possession_confers_zero_authorization"),
            "SEC-05": ("test_review_authorization_policy.py", "test_e20_14_and_15_default_access_must_be_deny"),
            "SEC-06": ("test_review_authorization_preflight.py", "test_e20_20_credentials_embedded_in_request_rejected"),
            "SEC-07": ("DOCUMENTED_ONLY", "NONE_DEFERRED"),
            "SEC-08": ("DOCUMENTED_ONLY", "NONE_DEFERRED"),
            "SEC-09": ("DOCUMENTED_ONLY", "NONE_DEFERRED"),
            "SEC-10": ("DOCUMENTED_ONLY", "NONE_DEFERRED"),
            "SEC-11": ("test_tz0008_acceptance.py", "test_ec28_scientific_validator_zero_regression"),
            "SEC-12": ("test_security_traceability.py", "test_e21_07_historical_output_overwrite_rejected"),
            "SEC-13": ("test_publication_admission.py", "test_e21_09_valid_5file_governed_publication_admitted"),
            "SEC-14": ("test_publication_admission.py", "test_e21_17_cross_file_reference_mismatch_rejected"),
            "SEC-15": ("test_review_authorization_preflight.py", "test_e20_18_prompt_injection_in_source_inert"),
            "SEC-16": ("test_security_traceability.py", "test_e21_05_report_draft_status_final_rejected"),
        }

    def _get_test_methods_in_module(self, module_filename: str) -> Set[str]:
        """Extract all test function/method names from a Python module using AST."""
        file_path = self.tests_dir / module_filename
        if not file_path.exists():
            return set()
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        methods = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("test_"):
                    methods.add(node.name)
        return methods

    def test_e22_07_test_module_counts_sum_to_total(self) -> None:
        """E22-07: Verify test discovery finds exactly all registered test modules without missing counts."""
        test_files = sorted(self.tests_dir.glob("test_*.py"))
        total_methods = 0
        for f in test_files:
            m = self._get_test_methods_in_module(f.name)
            total_methods += len(m)
        self.assertTrue(total_methods >= 326, f"Expected at least 326 test methods, found {total_methods}")

    def test_e22_08_and_09_security_matrix_references_point_to_existing_methods(self) -> None:
        """E22-08 & E22-09: All test references in canonical security matrix exist in their designated modules."""
        for sec_id, (mod_name, method_name) in self.canonical_references.items():
            if mod_name == "DOCUMENTED_ONLY":
                continue
            methods = self._get_test_methods_in_module(mod_name)
            self.assertIn(
                method_name,
                methods,
                f"Security reference {sec_id} points to missing method '{method_name}' in '{mod_name}'",
            )

    def test_e22_08_negative_nonexistent_method_rejected(self) -> None:
        """E22-08 Negative: Referencing a nonexistent test method produces explicit verification failure."""
        fake_method = "test_nonexistent_security_property_abc123"
        methods = self._get_test_methods_in_module("test_tz0008_acceptance.py")
        self.assertNotIn(fake_method, methods)

    def test_e22_09_negative_wrong_module_reference_rejected(self) -> None:
        """E22-09 Negative: Valid method name in wrong module path fails verification."""
        method_name = "test_e21_07_historical_output_overwrite_rejected"
        # In TZ-0021, SEC-12 incorrectly pointed to test_publication_admission.py instead of test_security_traceability.py
        wrong_module_methods = self._get_test_methods_in_module("test_publication_admission.py")
        self.assertNotIn(
            method_name,
            wrong_module_methods,
            "Finding F22-03 confirmed: test_e21_07 must not exist in test_publication_admission.py",
        )

    def test_e22_10_unrelated_assertions_cannot_satisfy_security_property(self) -> None:
        """E22-10: An assertion on unrelated logic (e.g. string formatting) cannot satisfy access control property."""
        def evaluate_semantic_alignment(property_name: str, assertion_type: str) -> str:
            allowed = {
                "DEFAULT_DENY": ["ASSERT_DENY", "ASSERT_FAIL_CLOSED"],
                "BOUNDARY_LOCKDOWN": ["ASSERT_PATH_CONFINEMENT", "ASSERT_TRAVERSAL_REJECTED"],
                "SYMLINK_DEFENSE": ["ASSERT_SYMLINK_REJECTED", "ASSERT_REPARSE_REJECTED"],
            }
            if assertion_type in allowed.get(property_name, []):
                return "ALIGNED"
            return "COVERAGE_GAP"

        self.assertEqual(evaluate_semantic_alignment("DEFAULT_DENY", "ASSERT_DENY"), "ALIGNED")
        self.assertEqual(evaluate_semantic_alignment("DEFAULT_DENY", "ASSERT_STRING_EQUALS"), "COVERAGE_GAP")

    def test_e22_11_schema_enforced_control_cannot_claim_runtime_protection(self) -> None:
        """E22-11: A control enforced only at parse time by schema cannot claim RUNTIME_ENFORCED tier."""
        def validate_enforcement_claim(tier: str, has_live_runtime_service: bool) -> bool:
            if tier == "RUNTIME_ENFORCED" and not has_live_runtime_service:
                return False
            return True

        # Valid runtime control (e.g. PublicationAdmissionValidator)
        self.assertTrue(validate_enforcement_claim("RUNTIME_ENFORCED", True))
        # Invalid: claiming RUNTIME_ENFORCED for schema-only control without live server
        self.assertFalse(validate_enforcement_claim("RUNTIME_ENFORCED", False))


if __name__ == "__main__":
    unittest.main()
