# -*- coding: utf-8 -*-
"""Filesystem Inspection Fail-Closed Verification Test Suite (TZ-0027 / GAP-E24-22).

Verifies that:
- Injected PermissionError or OSError during target_dir inspection (lstat, resolve)
  immediately returns REJECTED with CANONICAL_BOUNDARY_VIOLATION.
- Injected PermissionError during directory item iteration or item-level lstat
  immediately returns REJECTED with CANONICAL_BOUNDARY_VIOLATION.
- Zero files are read or written after an inspection failure.
- Valid synthetic publications continue to admit successfully with zero regressions.
"""

from __future__ import annotations

import os
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from pipeline.synthesis.publication_admission import PublicationAdmissionValidator
from tests.fixture_lifecycle import safe_clean_child_fixture
from tests.synthetic_publication_factory import SyntheticPublicationFactory


class TestInspectionFailClosed(unittest.TestCase):
    """Test suite validating fail-closed handling of filesystem inspection errors."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "test_inspection_fail_closed"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.validator = PublicationAdmissionValidator(project_root=cls.project_root)

        # Create one valid governed synthetic suite for inspection tests
        cls.valid_suite = SyntheticPublicationFactory.create_publication_suite(
            cls.tmp_base / "valid_governed_suite",
            pilot_kind="direct",
            governed=True,
            task_id="TZ-0027",
            project_root=cls.project_root,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        # CALL-008 remediation: preserve shared parent cls.tmp_base, safely clean owned child fixture
        if hasattr(cls, "valid_suite") and cls.valid_suite.exists():
            safe_clean_child_fixture(child_dir=cls.valid_suite, approved_parent=cls.tmp_base)

    def test_e24_22_01_target_lstat_permission_error_rejected(self) -> None:
        """E24-22-01: os.lstat raising PermissionError on target_dir causes immediate REJECTED."""
        orig_lstat = os.lstat

        def mocked_lstat(path, *args, **kwargs):
            if str(self.valid_suite) == str(path):
                raise PermissionError("Simulated Access Denied on target_dir lstat")
            return orig_lstat(path, *args, **kwargs)

        with patch("os.lstat", side_effect=mocked_lstat):
            res = self.validator.validate_admission(self.valid_suite)

        self.assertEqual(res["admission_status"], "REJECTED")
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", res["error_codes"])
        self.assertEqual(res["access_effect"], "NONE")
        self.assertEqual(res["report_status"], "DRAFT")
        self.assertEqual(res["review_status"], "PENDING")

    def test_e24_22_02_ancestor_lstat_permission_error_rejected(self) -> None:
        """E24-22-02: OSError encountered during ancestor hierarchy inspection causes REJECTED."""
        orig_islink = os.path.islink
        parent_dir = self.valid_suite.parent

        def mocked_islink(path, *args, **kwargs):
            if str(parent_dir) == str(path):
                raise PermissionError("Simulated Access Denied on parent traversal")
            return orig_islink(path, *args, **kwargs)

        with patch("os.path.islink", side_effect=mocked_islink):
            res = self.validator.validate_admission(self.valid_suite)

        self.assertEqual(res["admission_status"], "REJECTED")
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", res["error_codes"])

    def test_e24_22_03_item_lstat_permission_error_rejected(self) -> None:
        """E24-22-03: os.lstat raising PermissionError on directory item causes REJECTED."""
        orig_lstat = os.lstat
        manifest_path = self.valid_suite / "manifest.json"

        def mocked_lstat(path, *args, **kwargs):
            if str(manifest_path) == str(path):
                raise PermissionError("Simulated Access Denied on item lstat")
            return orig_lstat(path, *args, **kwargs)

        with patch("os.lstat", side_effect=mocked_lstat):
            res = self.validator.validate_admission(self.valid_suite)

        self.assertEqual(res["admission_status"], "REJECTED")
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", res["error_codes"])
        self.assertEqual(res["manifest_integrity_status"], "CORRUPTED")

    def test_e24_22_04_iterdir_permission_error_rejected(self) -> None:
        """E24-22-04: target_dir.iterdir() raising PermissionError causes REJECTED."""
        with patch.object(Path, "iterdir", side_effect=PermissionError("Simulated Access Denied on iterdir")):
            res = self.validator.validate_admission(self.valid_suite)

        self.assertEqual(res["admission_status"], "REJECTED")
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", res["error_codes"])

    def test_e24_22_05_resolve_permission_error_rejected(self) -> None:
        """E24-22-05: Path.resolve raising OSError/PermissionError causes REJECTED."""
        with patch.object(Path, "resolve", side_effect=PermissionError("Simulated Access Denied on resolve")):
            res = self.validator.validate_admission(self.valid_suite)

        self.assertEqual(res["admission_status"], "REJECTED")
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", res["error_codes"])

    def test_e24_22_06_zero_reads_after_inspection_failure(self) -> None:
        """E24-22-06: Zero manifest or report draft files are read after inspection failure."""
        manifest_file = self.valid_suite / "manifest.json"
        reads_attempted = []

        orig_read_text = Path.read_text

        def tracked_read_text(path_obj, *args, **kwargs):
            reads_attempted.append(str(path_obj))
            return orig_read_text(path_obj, *args, **kwargs)

        orig_lstat = os.lstat

        def mocked_lstat(path, *args, **kwargs):
            if str(self.valid_suite) == str(path):
                raise PermissionError("Access Denied on lstat")
            return orig_lstat(path, *args, **kwargs)

        with patch("os.lstat", side_effect=mocked_lstat), patch.object(Path, "read_text", side_effect=tracked_read_text):
            res = self.validator.validate_admission(self.valid_suite)

        self.assertEqual(res["admission_status"], "REJECTED")
        # Assert manifest was never read
        self.assertNotIn(str(manifest_file), reads_attempted)
        self.assertEqual(len(reads_attempted), 0, "No files may be read after inspection error")

    def test_e24_22_07_zero_writes_during_admission(self) -> None:
        """E24-22-07: Admission validation is strictly read-only and never writes any file."""
        writes_attempted = []

        orig_write_text = Path.write_text

        def tracked_write_text(path_obj, *args, **kwargs):
            writes_attempted.append(str(path_obj))
            return orig_write_text(path_obj, *args, **kwargs)

        with patch.object(Path, "write_text", side_effect=tracked_write_text):
            res = self.validator.validate_admission(self.valid_suite)

        self.assertEqual(res["admission_status"], "POLICY_VERIFIED_LOCAL_SYNTHETIC")
        self.assertEqual(len(writes_attempted), 0, "Admission validator must perform 0 write operations")

    def test_e24_22_08_valid_synthetic_admission_preserved(self) -> None:
        """E24-22-08: Normal valid synthetic publication admits cleanly without regression."""
        res = self.validator.validate_admission(self.valid_suite)
        self.assertEqual(res["admission_status"], "POLICY_VERIFIED_LOCAL_SYNTHETIC")
        self.assertEqual(res["manifest_integrity_status"], "VERIFIED")
        self.assertEqual(res["schema_integrity_status"], "VERIFIED")
        self.assertEqual(res["policy_integrity_status"], "VERIFIED")
        self.assertEqual(len(res["error_codes"]), 0)


if __name__ == "__main__":
    unittest.main()
