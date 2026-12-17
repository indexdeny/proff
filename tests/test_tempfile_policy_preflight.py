# -*- coding: utf-8 -*-
"""Project-Wide Tempfile Confinement Policy Preflight Test Suite (TZ-0029).

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Target Task: TZ-0029-project-wide-tempfile-confinement-preflight

Standard-library Python only. Validates that:
- Static preflight policy detects and rejects unconfined creator calls.
- Static preflight policy detects aliased imports and function aliases.
- Static preflight policy detects positional `dir` parameters and `dir=None`.
- Static preflight policy rejects relative path traversal (`..`) and out-of-root paths.
- Static preflight policy rejects prohibited APIs (`tempfile.mktemp`).
- Static preflight policy fails closed on syntax errors or boundary violations.
- Comments and docstrings do not trigger false positives.
- Runtime guard restores monkeypatches after exceptions.
- Dedicated regression test enforces policy compliance across the physical test corpus.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import tempfile
from typing import Any, Dict, List
import unittest

from project_state.tools.tempfile_policy_preflight import (
    TempfilePolicyPreflightEngine,
    TempfileCallVisitor,
)
from tests.test_tempfile_confinement import TempfileConfinementGuard
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestTempfilePolicyPreflight(unittest.TestCase):
    """Rigorous verification of the project-wide tempfile policy preflight engine."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.engine = TempfilePolicyPreflightEngine(project_root=cls.project_root, strict=True)
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_preflight_suite").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.owned_fixtures: set[Path] = set()

    @classmethod
    def tearDownClass(cls) -> None:
        # Historical lineage (CALL-101): migrated in Wave 4C from legacy shutil.rmtree to safe_clean_child_fixture
        if hasattr(cls, "owned_fixtures"):
            for child in list(cls.owned_fixtures):
                if child.exists():
                    safe_clean_child_fixture(
                        child_dir=child,
                        approved_parent=cls.tmp_base,
                        raise_on_error=True,
                    )

    # =========================================================================
    # 1. Negative Syntactic Bypass Tests (FR-07)
    # =========================================================================

    def test_e29_01_missing_dir_on_mkdtemp_rejected(self) -> None:
        """E29-01: Static checker rejects mkdtemp omitting mandatory dir parameter."""
        snippet = """
import tempfile
p = tempfile.mkdtemp(prefix="unconfined_")
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")
        self.assertIn("MISSING_DIR_PARAMETER", findings[0]["reason"])

    def test_e29_02_explicit_dir_none_rejected(self) -> None:
        """E29-02: Static checker detects and rejects explicit dir=None."""
        snippet = """
import tempfile
p = tempfile.mkdtemp(prefix="unconfined_", dir=None)
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")
        self.assertIn("EXPLICIT_NONE_DIR", findings[0]["reason"])

    def test_e29_03_aliased_tempfile_module_import_detected(self) -> None:
        """E29-03: Static checker detects module alias imports (import tempfile as tf)."""
        snippet = """
import tempfile as tf
p = tf.mkdtemp(prefix="aliased_")
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")
        self.assertIn("MISSING_DIR_PARAMETER", findings[0]["reason"])

    def test_e29_04_direct_function_import_alias_detected(self) -> None:
        """E29-04: Static checker detects direct function import aliases."""
        snippet = """
from tempfile import mkdtemp as custom_mkdtemp
p = custom_mkdtemp(prefix="custom_")
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")
        self.assertEqual(findings[0]["function"], "mkdtemp")

    def test_e29_05_temporary_directory_without_dir_rejected(self) -> None:
        """E29-05: Static checker detects TemporaryDirectory without dir parameter."""
        snippet = """
from tempfile import TemporaryDirectory
with TemporaryDirectory() as d:
    pass
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")
        self.assertEqual(findings[0]["function"], "TemporaryDirectory")

    def test_e29_06_mkstemp_without_dir_rejected(self) -> None:
        """E29-06: Static checker detects mkstemp without dir parameter."""
        snippet = """
import tempfile
fd, p = tempfile.mkstemp(prefix="unconfined_file_")
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")
        self.assertEqual(findings[0]["function"], "mkstemp")

    def test_e29_07_named_temporary_file_without_dir_rejected(self) -> None:
        """E29-07: Static checker detects NamedTemporaryFile without dir parameter."""
        snippet = """
import tempfile
f = tempfile.NamedTemporaryFile(suffix=".txt")
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")
        self.assertEqual(findings[0]["function"], "NamedTemporaryFile")

    def test_e29_08_valid_project_local_temp_base_accepted(self) -> None:
        """E29-08: Static checker accepts valid project-confined fixture base."""
        snippet = """
import tempfile
p = tempfile.mkdtemp(dir=self.tmp_base, prefix="valid_")
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "EXPLICIT_PROJECT_CONFINED")
        self.assertIn("Validated project attribute base", findings[0]["reason"])

    def test_e29_09_relative_traversal_escape_rejected(self) -> None:
        """E29-09: Static checker rejects literal path traversal expressions."""
        snippet = """
import tempfile
p = tempfile.mkdtemp(dir="../../outside")
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")
        self.assertIn("TRAVERSAL_DIR_REJECTED", findings[0]["reason"])

    def test_e29_10_simulated_symlink_or_out_of_root_escape_rejected(self) -> None:
        """E29-10: Static checker rejects absolute paths outside canonical project root."""
        outside_path = "C:\\Windows\\System32\\forbidden_temp"
        snippet = f"""
import tempfile
p = tempfile.mkdtemp(dir=r"{outside_path}")
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")
        self.assertIn("OUTSIDE_ROOT_DIR", findings[0]["reason"])

    def test_e29_11_dynamic_directory_expression_review_required(self) -> None:
        """E29-11: Static checker flags indeterminate dynamic directory expressions as REVIEW_REQUIRED."""
        snippet = """
import tempfile
p = tempfile.mkdtemp(dir=compute_unknown_location())
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "REVIEW_REQUIRED")
        self.assertIn("Indeterminate base expression", findings[0]["reason"])

    def test_e29_12_unrecognized_wrapper_invocation_star_import_detected(self) -> None:
        """E29-12: Static checker detects creator calls imported via 'from tempfile import *'."""
        snippet = """
from tempfile import *
p = mkdtemp(prefix="star_")
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")

    def test_e29_13_malformed_source_file_fails_closed(self) -> None:
        """E29-13: Static checker fails closed on Python syntax errors without silent skipping."""
        malformed = "def broken_syntax(:\n    pass\n"
        findings = self.engine.audit_source(malformed)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED")
        self.assertIn("SYNTAX_ERROR_REJECT", findings[0]["reason"])

    def test_e29_14_prohibited_mktemp_api_rejected(self) -> None:
        """E29-14: Static checker rejects deprecated and insecure tempfile.mktemp API."""
        snippet = """
import tempfile
p = tempfile.mktemp(dir=self.tmp_base)
"""
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "PROHIBITED")
        self.assertIn("PROHIBITED_API_REJECT", findings[0]["reason"])

    def test_e29_15_comments_and_docstrings_no_false_positives(self) -> None:
        """E29-15: Non-executable comments, docstrings, and strings produce zero findings."""
        snippet = '''
"""
This docstring mentions tempfile.mkdtemp(prefix="doc_") but is non-executable.
Also mentions: from tempfile import mktemp.
"""
# Comment: tempfile.mkdtemp() without dir
message = "tempfile.mkdtemp() string literal"
'''
        findings = self.engine.audit_source(snippet)
        self.assertEqual(len(findings), 0)

    def test_e29_16_runtime_guard_restoration_after_exception(self) -> None:
        """E29-16: Runtime guard restores standard library monkeypatches even when exception occurs."""
        orig_mkdtemp = tempfile.mkdtemp
        guard = TempfileConfinementGuard(project_root=self.project_root)

        with self.assertRaises(RuntimeError):
            with guard:
                self.assertNotEqual(tempfile.mkdtemp, orig_mkdtemp)
                raise RuntimeError("Simulated test fixture crash")

        # Verify restoration post-exception
        self.assertEqual(tempfile.mkdtemp, orig_mkdtemp)

    def test_e29_17_full_test_corpus_policy_compliance_regression(self) -> None:
        """E29-17: Dedicated regression test enforcing full-corpus tempfile policy compliance."""
        report = self.engine.scan_paths(["tests"])
        self.assertTrue(report["policy_pass"], f"Policy preflight failed: {report['metrics']}")
        self.assertEqual(report["metrics"]["UNCONFINED"], 0)
        self.assertEqual(report["metrics"]["PROHIBITED"], 0)
        self.assertEqual(report["metrics"]["REVIEW_REQUIRED"], 0)

    def test_e29_18_positional_dir_argument_accepted_and_rejected(self) -> None:
        """E29-18: Positional dir argument index handling in mkdtemp(suffix, prefix, dir)."""
        # Valid positional dir
        valid_snippet = """
import tempfile
p = tempfile.mkdtemp(None, "pref_", self.tmp_base)
"""
        findings = self.engine.audit_source(valid_snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "EXPLICIT_PROJECT_CONFINED")

        # Invalid positional dir (None)
        none_snippet = """
import tempfile
p = tempfile.mkdtemp(None, "pref_", None)
"""
        findings_none = self.engine.audit_source(none_snippet)
        self.assertEqual(len(findings_none), 1)
        self.assertEqual(findings_none[0]["verdict"], "UNCONFINED")


if __name__ == "__main__":
    unittest.main()
