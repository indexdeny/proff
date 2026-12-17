# -*- coding: utf-8 -*-
"""Unit tests for Acceptance Evidence Reporting, CLI Actions, and Parity Assurance.

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Task: TZ-0026-fail-closed-acceptance-evidence-hardening

Verifies:
- F26-03: Feature-complete execution of all 6 actions (inventory, raw-integrity, security-audit, e24-matrix, all, self-test).
- E26-14: Unsupported CLI action is rejected fail-closed.
- E26-24: JSON and Markdown cross-artifact parity assurance.
- E26-25: Atomic evidence generation and rollback on simulated write failure.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from project_state.tools.acceptance_evidence import (
    AcceptanceEvidenceEngineV2,
    execute_atomic_generation,
    ENGINE_VERSION,
)
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestAcceptanceEvidenceReporting(unittest.TestCase):
    """Test suite validating evidence reporting domains, actions, parity, and atomic promotion."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.engine = AcceptanceEvidenceEngineV2(project_root=cls.project_root)
        cls.staging_base = cls.project_root / "outputs" / "staging" / "reporting_unit_tests"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.owned_fixtures: set[Path] = set()

        cls.tmp_base = Path(tempfile.mkdtemp(prefix="run_", dir=cls.staging_base))
        cls.owned_fixtures.add(cls.tmp_base)

        cls.tool_path = cls.project_root / "project_state" / "tools" / "acceptance_evidence.py"
        cls.python_exe = sys.executable

        # Create a valid synthetic test log for CLI tests
        cls.synth_log = cls.tmp_base / "SYNTH_BASELINE.log"
        cls.synth_log.write_text(
            "test_one (pkg.Module.test_one) ... ok\n"
            "test_two (pkg.Module.test_two) ... ok\n\n"
            "----------------------------------------------------------------------\n"
            "Ran 2 tests in 0.120s\n\n"
            "OK\n",
            encoding="utf-8",
        )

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
    # 1. Verification of Individual CLI Actions (F26-03)
    # =========================================================================

    def test_e26_rep_01_cli_self_test_action(self) -> None:
        """--action self-test executes internal verification and exits 0."""
        cmd = [self.python_exe, str(self.tool_path), "--action", "self-test"]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(self.project_root))
        self.assertEqual(res.returncode, 0)
        self.assertIn("AcceptanceEvidenceEngineV2 self-tests: PASS", res.stdout)

    def test_e26_rep_02_cli_raw_integrity_action(self) -> None:
        """--action raw-integrity generates RAW_LOG_INTEGRITY.json and .md."""
        out_dir = self.tmp_base / "raw_integrity_out"
        cmd = [
            self.python_exe, str(self.tool_path),
            "--action", "raw-integrity",
            "--log-path", str(self.synth_log),
            "--out-dir", str(out_dir),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(self.project_root))
        self.assertEqual(res.returncode, 0)
        self.assertTrue((out_dir / "RAW_LOG_INTEGRITY.json").exists())
        self.assertTrue((out_dir / "RAW_LOG_INTEGRITY.md").exists())

        raw_json = json.loads((out_dir / "RAW_LOG_INTEGRITY.json").read_text(encoding="utf-8"))
        self.assertEqual(raw_json["integrity_verdict"], "INTEGRITY_VERIFIED")
        self.assertEqual(raw_json["parsed_test_count"], 2)

    def test_e26_rep_03_cli_security_audit_action(self) -> None:
        """--action security-audit generates SECURITY_REFERENCE_EXECUTION_AUDIT.json and .md."""
        out_dir = self.tmp_base / "sec_audit_out"
        cmd = [
            self.python_exe, str(self.tool_path),
            "--action", "security-audit",
            "--log-path", str(self.synth_log),
            "--out-dir", str(out_dir),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(self.project_root))
        self.assertEqual(res.returncode, 0)
        self.assertTrue((out_dir / "SECURITY_REFERENCE_EXECUTION_AUDIT.json").exists())
        self.assertTrue((out_dir / "SECURITY_REFERENCE_EXECUTION_AUDIT.md").exists())

        sec_json = json.loads((out_dir / "SECURITY_REFERENCE_EXECUTION_AUDIT.json").read_text(encoding="utf-8"))
        self.assertEqual(sec_json["implemented_requirements_count"], 12)
        self.assertEqual(sec_json["deferred_requirements_count"], 4)

    def test_e26_rep_04_cli_e24_matrix_action(self) -> None:
        """--action e24-matrix generates E24_COVERAGE_RECONCILIATION.json and .md."""
        out_dir = self.tmp_base / "e24_matrix_out"
        cmd = [
            self.python_exe, str(self.tool_path),
            "--action", "e24-matrix",
            "--log-path", str(self.synth_log),
            "--out-dir", str(out_dir),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(self.project_root))
        self.assertEqual(res.returncode, 0)
        self.assertTrue((out_dir / "E24_COVERAGE_RECONCILIATION.json").exists())
        self.assertTrue((out_dir / "E24_COVERAGE_RECONCILIATION.md").exists())

        e24_json = json.loads((out_dir / "E24_COVERAGE_RECONCILIATION.json").read_text(encoding="utf-8"))
        self.assertEqual(e24_json["summary"]["directly_covered_count"], 19)
        self.assertEqual(e24_json["summary"]["residual_gap_count"], 3)

    def test_e26_rep_05_cli_unsupported_action_rejected(self) -> None:
        """E26-14: Unsupported CLI action is rejected fail-closed with error."""
        cmd = [self.python_exe, str(self.tool_path), "--action", "invalid-action"]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(self.project_root))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("invalid choice", res.stderr)

    # =========================================================================
    # 2. Comprehensive --action all Execution & JSON/MD Parity (E26-24)
    # =========================================================================

    def test_e26_rep_06_action_all_generates_all_four_domains_with_parity(self) -> None:
        """E26-24 & F26-03: --action all generates all 4 domains in JSON and Markdown with parity."""
        # Generate a matching log for full inventory reconciliation
        disc = self.engine.discover_tests()
        lines = []
        for tid in disc["unique_ids"]:
            parts = tid.split(".")
            lines.append(f"{parts[2]} ({parts[0]}.{parts[1]}.{parts[2]}) ... ok")
        lines.append("")
        lines.append("----------------------------------------------------------------------")
        lines.append(f"Ran {len(disc['unique_ids'])} tests in 1.234s")
        lines.append("")
        lines.append("OK")
        matching_log = self.tmp_base / "ALL_DOMAINS_MATCHING.log"
        matching_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

        out_dir = self.tmp_base / "all_domains_out"
        cmd = [
            self.python_exe, str(self.tool_path),
            "--action", "all",
            "--log-path", str(matching_log),
            "--out-dir", str(out_dir),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(self.project_root))
        self.assertEqual(res.returncode, 0)

        expected_pairs = [
            "TEST_INVENTORY",
            "RAW_LOG_INTEGRITY",
            "SECURITY_REFERENCE_EXECUTION_AUDIT",
            "E24_COVERAGE_RECONCILIATION",
        ]

        for stem in expected_pairs:
            j_path = out_dir / f"{stem}.json"
            m_path = out_dir / f"{stem}.md"
            self.assertTrue(j_path.exists(), f"Missing {j_path.name}")
            self.assertTrue(m_path.exists(), f"Missing {m_path.name}")

            # Verify parity content
            j_data = json.loads(j_path.read_text(encoding="utf-8"))
            m_text = m_path.read_text(encoding="utf-8")

            if stem == "TEST_INVENTORY":
                self.assertIn(str(j_data["total_tests_count"]), m_text)
                self.assertIn(str(j_data["total_modules_count"]), m_text)
                self.assertIn(j_data["raw_log_sha256"], m_text)
            elif stem == "RAW_LOG_INTEGRITY":
                self.assertIn(j_data["sha256_hash"], m_text)
                self.assertIn(j_data["integrity_verdict"], m_text)
                self.assertIn(str(j_data["parsed_test_count"]), m_text)
            elif stem == "SECURITY_REFERENCE_EXECUTION_AUDIT":
                self.assertIn(str(j_data["implemented_requirements_count"]), m_text)
                self.assertIn(str(j_data["deferred_requirements_count"]), m_text)
            elif stem == "E24_COVERAGE_RECONCILIATION":
                self.assertIn(str(j_data["summary"]["directly_covered_count"]), m_text)
                self.assertIn(str(j_data["summary"]["residual_gap_count"]), m_text)

    # =========================================================================
    # 3. Atomic Promotion & Rollback on Simulated Failure (E26-25)
    # =========================================================================

    def test_e26_rep_07_atomic_rollback_on_generation_failure(self) -> None:
        """E26-25: A failure during generation aborts promotion and leaves target clean."""
        target_dir = self.tmp_base / "atomic_target_dir"
        target_dir.mkdir(parents=True, exist_ok=True)

        # Place a marker file in target
        (target_dir / "existing_marker.txt").write_text("initial", encoding="utf-8")

        # Mock an invalid log that fails parser during atomic generation
        corrupt_log = self.tmp_base / "corrupt_atomic.log"
        corrupt_log.write_text("malformed log text without footer", encoding="utf-8")

        with self.assertRaises(ValueError):
            execute_atomic_generation(self.engine, "all", corrupt_log, target_dir)

        # Assert target directory contains ONLY the initial marker and 0 partial outputs
        target_files = list(target_dir.glob("*"))
        self.assertEqual(len(target_files), 1)
        self.assertEqual(target_files[0].name, "existing_marker.txt")


if __name__ == "__main__":
    unittest.main()
