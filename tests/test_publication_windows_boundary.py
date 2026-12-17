# -*- coding: utf-8 -*-
"""Windows Filesystem Boundary Hardening & Path Safety Test Suite (TZ-0023 - FR-11).

Validates that PublicationAdmissionValidator enforces robust, fail-closed boundaries
against nine Windows NTFS threat classes:
1. Canonical path traversal outside project root
2. UNC network shares (\\\\ and //)
3. Device and extended-length paths (\\\\?\\ and \\\\.\\)
4. Alternate Data Streams (colon syntax beyond drive index 1)
5. Drive-relative paths (C:path without root slash)
6. NTFS directory junctions (mklink /J)
7. Symbolic links (mklink /D)
8. Generic reparse points (stat.FILE_ATTRIBUTE_REPARSE_POINT)
9. Restricted private data directories (tg_save, inputs/raw_exports)
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
from unittest.mock import MagicMock, patch
import unittest

from pipeline.synthesis.publication_admission import PublicationAdmissionValidator
from tests.fixture_lifecycle import safe_clean_child_fixture
from tests.synthetic_publication_factory import SyntheticPublicationFactory


class TestPublicationWindowsBoundary(unittest.TestCase):
    """Rigorous Windows filesystem boundary validation tests."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.validator = PublicationAdmissionValidator(project_root=cls.project_root)

        cls.tmp_base = cls.project_root / "outputs" / "staging" / "win_boundary_tests"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        bundle = SyntheticPublicationFactory.create_isolated_pilot_bundle(cls.tmp_base, cls.project_root)
        cls.pilot_bundles = list(bundle.values())

        cls.scratch_dir = cls.tmp_base / f"tmp_scratch_{os.urandom(4).hex()}"
        cls.scratch_dir.mkdir(parents=True, exist_ok=True)

        cls.pilot_direct = bundle["direct_standard"]
        cls.pilot_governed = bundle["direct_governed"]

    @classmethod
    def tearDownClass(cls) -> None:
        # CALL-072 remediation: preserve shared parent cls.tmp_base, safely clean owned children
        if hasattr(cls, "pilot_bundles"):
            for bundle in cls.pilot_bundles:
                if bundle.exists():
                    safe_clean_child_fixture(child_dir=bundle, approved_parent=cls.tmp_base)
        if hasattr(cls, "scratch_dir") and cls.scratch_dir.exists():
            safe_clean_child_fixture(child_dir=cls.scratch_dir, approved_parent=cls.tmp_base)

    # =========================================================================
    # Lexical Path Form Tests (ADS, UNC, Drive-Relative, Traversal)
    # =========================================================================

    def test_e23_win_01_safe_canonical_path_passes_boundary_check(self) -> None:
        """E23-WIN-01: Standard physical synthetic publication directory passes boundary check with zero errors."""
        errors = cls_errors = self.validator._verify_boundary_confinement(self.pilot_direct)
        self.assertEqual(cls_errors, [], f"Unexpected boundary errors on safe path: {cls_errors}")

    def test_e23_win_02_relative_traversal_outside_root_rejected(self) -> None:
        """E23-WIN-02: Relative traversal path escaping the project root is rejected fail-closed."""
        escaped_path = self.project_root / "outputs" / "reports" / ".." / ".." / ".." / "unauthorized_external"
        errors = self.validator._verify_boundary_confinement(escaped_path)
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", errors)

    def test_e23_win_03_unc_network_share_syntax_rejected(self) -> None:
        """E23-WIN-03: UNC network share paths (starting with \\\\ or //) are rejected pre-resolution."""
        unc_paths = [
            Path(r"\\127.0.0.1\c$\secrets"),
            Path(r"\\remote-server\share\dataset"),
            Path("//server/share/suite"),
        ]
        for p in unc_paths:
            errors = self.validator._verify_boundary_confinement(p)
            self.assertIn("WINDOWS_UNSAFE_PATH_SYNTAX_REJECTED", errors)
            self.assertIn("CANONICAL_BOUNDARY_VIOLATION", errors)

    def test_e23_win_04_device_and_extended_length_path_rejected(self) -> None:
        """E23-WIN-04: Extended-length (\\\\?\\) and device (\\\\.\\) path syntax is rejected pre-resolution."""
        device_paths = [
            Path(r"\\?\<PROJECT_ROOT>\outputs"),
            Path(r"\\.\COM1"),
            Path(r"\\.\PhysicalDrive0"),
        ]
        for p in device_paths:
            errors = self.validator._verify_boundary_confinement(p)
            self.assertIn("WINDOWS_UNSAFE_PATH_SYNTAX_REJECTED", errors)
            self.assertIn("CANONICAL_BOUNDARY_VIOLATION", errors)

    def test_e23_win_05_alternate_data_stream_syntax_rejected(self) -> None:
        """E23-WIN-05: Alternate Data Stream (ADS) colon syntax is rejected pre-resolution."""
        ads_paths = [
            Path(r"outputs\reports\synthesis\pilot_direct_run1:secret_stream"),
            Path(r"<PROJECT_ROOT>\outputs\reports:hidden_zone"),
            Path(r"draft_report.json:zone_identifier"),
        ]
        for p in ads_paths:
            errors = self.validator._verify_boundary_confinement(p)
            self.assertIn("WINDOWS_ALTERNATE_DATA_STREAM_REJECTED", errors)
            self.assertIn("CANONICAL_BOUNDARY_VIOLATION", errors)

    def test_e23_win_06_drive_relative_path_rejected(self) -> None:
        """E23-WIN-06: Drive-relative path (e.g. C:sub\\dir without slash) is rejected pre-resolution."""
        # Drive-relative path: has drive letter, but no root slash
        drive_rel = Path(r"C:outputs\reports")
        if drive_rel.drive and not drive_rel.root:
            errors = self.validator._verify_boundary_confinement(drive_rel)
            self.assertIn("WINDOWS_DRIVE_RELATIVE_PATH_REJECTED", errors)
            self.assertIn("CANONICAL_BOUNDARY_VIOLATION", errors)

    def test_e23_win_07_private_restricted_directory_rejected(self) -> None:
        """E23-WIN-07: Paths referencing restricted private directories (tg_save, inputs/raw_exports) are blocked."""
        restricted_paths = [
            self.project_root / "tg_save",
            self.project_root / "tg_save" / "chats",
            self.project_root / "inputs" / "raw_exports",
            self.project_root / "inputs" / "reference_library" / "originals",
        ]
        for p in restricted_paths:
            errors = self.validator._verify_boundary_confinement(p)
            self.assertIn("PRIVATE_DATA_BOUNDARY_VIOLATION", errors)

    # =========================================================================
    # Physical & Mocked Junction and Symlink Tests
    # =========================================================================

    def test_e23_win_08_physical_ntfs_junction_rejected(self) -> None:
        """E23-WIN-08: Real NTFS directory junction created via mklink /J is detected and rejected."""
        src_dir = self.scratch_dir / "junc_target_src"
        dst_dir = self.scratch_dir / "junc_link_dst"
        src_dir.mkdir(parents=True, exist_ok=True)

        # Attempt creating NTFS junction inside project-confined scratch directory
        cmd = f'cmd /c "mklink /J \\"{dst_dir}\\" \\"{src_dir}\\""'
        proc = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        if proc.returncode != 0:
            # If Windows environment restricts mklink, record status without failing
            print("\n[NOTE] NTFS junction creation restricted by OS permissions; physical test = NOT_VERIFIED")
            return

        try:
            # Confirm destination is recognized as junction by Python 3.14
            self.assertTrue(os.path.isjunction(dst_dir) or (hasattr(dst_dir, "is_junction") and dst_dir.is_junction()))

            # Verify validator detects junction and rejects it fail-closed
            errors = self.validator._verify_boundary_confinement(dst_dir)
            self.assertIn("SYMLINK_OR_JUNCTION_ESCAPE_REJECTED", errors)
            self.assertIn("WINDOWS_JUNCTION_DETECTED", errors)

        finally:
            # Clean up junction link
            subprocess.run(f'cmd /c "rmdir \\"{dst_dir}\\""', shell=True, capture_output=True)
            if src_dir.exists():
                safe_clean_child_fixture(child_dir=src_dir, approved_parent=self.scratch_dir)

    def test_e23_win_09_mocked_junction_and_symlink_detection(self) -> None:
        """E23-WIN-09: Validator detects junctions and symlinks via mocked OS queries."""
        dummy_path = self.scratch_dir / "mock_test_dir"
        dummy_path.mkdir(parents=True, exist_ok=True)

        try:
            # 1. Mock junction detection
            with patch("os.path.isjunction", return_value=True):
                errors = self.validator._verify_boundary_confinement(dummy_path)
                self.assertIn("SYMLINK_OR_JUNCTION_ESCAPE_REJECTED", errors)
                self.assertIn("WINDOWS_JUNCTION_DETECTED", errors)

            # 2. Mock symlink detection
            with patch("os.path.islink", return_value=True):
                errors = self.validator._verify_boundary_confinement(dummy_path)
                self.assertIn("SYMLINK_OR_JUNCTION_ESCAPE_REJECTED", errors)
                self.assertIn("WINDOWS_SYMLINK_DETECTED", errors)

        finally:
            if dummy_path.exists():
                safe_clean_child_fixture(child_dir=dummy_path, approved_parent=self.scratch_dir)

    def test_e23_win_10_stat_reparse_point_attribute_detected(self) -> None:
        """E23-WIN-10: Generic reparse points with FILE_ATTRIBUTE_REPARSE_POINT are detected."""
        dummy_path = self.scratch_dir / "mock_reparse_dir"
        dummy_path.mkdir(parents=True, exist_ok=True)

        try:
            mock_stat = MagicMock()
            # 0x410: DIRECTORY | REPARSE_POINT
            mock_stat.st_file_attributes = stat.FILE_ATTRIBUTE_DIRECTORY | stat.FILE_ATTRIBUTE_REPARSE_POINT

            with patch("os.lstat", return_value=mock_stat):
                errors = self.validator._verify_boundary_confinement(dummy_path)
                self.assertIn("SYMLINK_OR_JUNCTION_ESCAPE_REJECTED", errors)
                self.assertIn("WINDOWS_REPARSE_POINT_DETECTED", errors)

        finally:
            if dummy_path.exists():
                safe_clean_child_fixture(child_dir=dummy_path, approved_parent=self.scratch_dir)

    def test_e23_win_11_ancestor_junction_traversal_rejected(self) -> None:
        """E23-WIN-11: If an ancestor directory in the path is a junction, admission is rejected."""
        dummy_parent = self.scratch_dir / "ancestor_junc"
        dummy_child = dummy_parent / "child_suite"

        def mock_isjunction(path_obj: Any) -> bool:
            return Path(path_obj) == dummy_parent

        with patch("os.path.isjunction", side_effect=mock_isjunction):
            errors = self.validator._verify_boundary_confinement(dummy_child)
            self.assertIn("SYMLINK_OR_JUNCTION_ESCAPE_REJECTED", errors)

    # =========================================================================
    # Admission Pipeline Status & Zero Write Tests
    # =========================================================================

    def test_e23_win_12_nonexistent_directory_admission_fails_closed(self) -> None:
        """E23-WIN-12: Nonexistent directory produces REJECTED status and TARGET_DIRECTORY_NOT_FOUND."""
        nonexistent = self.scratch_dir / "does_not_exist_abc123"
        res = self.validator.validate_admission(nonexistent)
        self.assertEqual(res["admission_status"], "REJECTED")
        self.assertIn("TARGET_DIRECTORY_NOT_FOUND", res["error_codes"])

    def test_e23_win_13_existing_permitted_synthetic_target_status_preserved(self) -> None:
        """E23-WIN-13: Valid synthetic outputs maintain exact admission statuses under hardened validation."""
        # Standard 4-file suite
        res_std = self.validator.validate_admission(self.pilot_direct)
        self.assertEqual(res_std["admission_status"], "LOCAL_DRAFT_ONLY")
        self.assertEqual(res_std["access_effect"], "NONE")

        # Governed 5-file suite
        res_gov = self.validator.validate_admission(self.pilot_governed)
        self.assertEqual(res_gov["admission_status"], "POLICY_VERIFIED_LOCAL_SYNTHETIC")
        self.assertEqual(res_gov["access_effect"], "NONE")

    def test_e23_win_14_zero_write_side_effects_guaranteed(self) -> None:
        """E23-WIN-14: Hardened admission validation generates strictly zero file modifications or additions."""
        before_hashes = {
            f.name: f.stat().st_mtime_ns for f in self.pilot_direct.iterdir() if f.is_file()
        }
        res = self.validator.validate_admission(self.pilot_direct)
        self.assertEqual(res["admission_status"], "LOCAL_DRAFT_ONLY")
        after_hashes = {
            f.name: f.stat().st_mtime_ns for f in self.pilot_direct.iterdir() if f.is_file()
        }
        self.assertEqual(before_hashes, after_hashes)


if __name__ == "__main__":
    unittest.main()
