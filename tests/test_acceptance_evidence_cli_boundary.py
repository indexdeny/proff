# -*- coding: utf-8 -*-
"""Unit tests for Acceptance Evidence Engine CLI Boundary Enforcement.

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Task: TZ-0026-fail-closed-acceptance-evidence-hardening

Verifies:
- F26-04: CLI path containment within Project Root (E26-15, E26-16).
- Rejection of historical task directory targeting (E26-17, E26-26).
- Rejection of private data directory targeting (E26-18).
- Rejection of traversal path escapes (E26-19).
- Rejection of protected output reports directory targeting.
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from project_state.tools.acceptance_evidence import (
    validate_input_path,
    validate_output_dir,
)
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestAcceptanceEvidenceCLIBoundary(unittest.TestCase):
    """Test suite validating boundary confinement and path validation for CLI."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "cli_boundary_tests"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.owned_fixtures: set[Path] = set()

        # Create a dummy valid input file in staging and register ownership
        cls.valid_log = cls.tmp_base / "dummy_valid.log"
        cls.valid_log.write_text("dummy", encoding="utf-8")
        cls.owned_fixtures.add(cls.valid_log)

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "owned_fixtures"):
            for child in list(cls.owned_fixtures):
                if child.exists():
                    safe_clean_child_fixture(
                        child_dir=child,
                        approved_parent=cls.tmp_base,
                    )

    # =========================================================================
    # 1. Input Path Boundary Validation (E26-15 & E26-18)
    # =========================================================================

    def test_e26_cli_01_input_path_outside_project_root_rejected(self) -> None:
        """E26-15: Input path outside project root raises PermissionError."""
        external_path = Path("C:/Windows/System32/drivers/etc/hosts")
        with self.assertRaises(PermissionError) as ctx:
            validate_input_path(external_path, self.project_root)
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", str(ctx.exception))

    def test_e26_cli_02_input_path_targeting_private_tg_save_rejected(self) -> None:
        """E26-18: Input path targeting tg_save raises PermissionError."""
        private_path = self.project_root / "tg_save" / "private_messages.json"
        with self.assertRaises(PermissionError) as ctx:
            validate_input_path(private_path, self.project_root)
        self.assertIn("PRIVACY_BOUNDARY_VIOLATION", str(ctx.exception))

    def test_e26_cli_03_nonexistent_input_file_rejected(self) -> None:
        """Non-existent input file raises FileNotFoundError."""
        nonexistent = self.tmp_base / "does_not_exist.log"
        with self.assertRaises(FileNotFoundError):
            validate_input_path(nonexistent, self.project_root)

    def test_e26_cli_04_traversal_escape_in_input_path_rejected(self) -> None:
        """E26-19: Path traversal escape in input path raises PermissionError."""
        traversal_path = self.tmp_base / ".." / ".." / ".." / ".." / "external.log"
        with self.assertRaises(PermissionError) as ctx:
            validate_input_path(traversal_path, self.project_root)
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", str(ctx.exception))

    # =========================================================================
    # 2. Output Directory Boundary Validation (E26-16, E26-17, E26-26)
    # =========================================================================

    def test_e26_cli_05_output_dir_outside_project_root_rejected(self) -> None:
        """E26-16: Output directory outside project root raises PermissionError."""
        external_dir = Path("<LOCAL_USER_HOME>/Desktop/other_folder")
        with self.assertRaises(PermissionError) as ctx:
            validate_output_dir(external_dir, self.project_root)
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", str(ctx.exception))

    def test_e26_cli_06_output_dir_targeting_historical_task_rejected(self) -> None:
        """E26-17 & E26-26: Output path targeting historical TZ container raises PermissionError."""
        historical_dir = self.project_root / "project_state" / "tasks" / "TZ-0025-automated-acceptance-evidence-isolation-verification"
        with self.assertRaises(PermissionError) as ctx:
            validate_output_dir(historical_dir, self.project_root)
        self.assertIn("HISTORICAL_TASK_IMMUTABILITY_VIOLATION", str(ctx.exception))

    def test_e26_cli_07_output_dir_targeting_reports_rejected(self) -> None:
        """E26-26: Output path targeting outputs/reports raises PermissionError."""
        reports_dir = self.project_root / "outputs" / "reports"
        with self.assertRaises(PermissionError) as ctx:
            validate_output_dir(reports_dir, self.project_root)
        self.assertIn("PROTECTED_OUTPUT_VIOLATION", str(ctx.exception))

    def test_e26_cli_08_output_dir_targeting_private_raw_exports_rejected(self) -> None:
        """E26-18: Output path targeting inputs/raw_exports raises PermissionError."""
        private_dir = self.project_root / "inputs" / "raw_exports"
        with self.assertRaises(PermissionError) as ctx:
            validate_output_dir(private_dir, self.project_root)
        self.assertIn("PRIVACY_BOUNDARY_VIOLATION", str(ctx.exception))

    def test_e26_cli_09_valid_in_root_paths_accepted(self) -> None:
        """Valid project-confined paths are normalized and accepted."""
        valid_in = validate_input_path(self.valid_log, self.project_root)
        self.assertEqual(valid_in, self.valid_log.resolve())

        valid_out = validate_output_dir(self.tmp_base, self.project_root)
        self.assertEqual(valid_out, self.tmp_base.resolve())


if __name__ == "__main__":
    unittest.main()
