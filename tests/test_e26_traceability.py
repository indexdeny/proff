# -*- coding: utf-8 -*-
"""E26 Negative Scenario Traceability Verification Test Suite (TZ-0027).

Audits and provides dedicated executable tests for the 6 questionable mappings from TZ-0026:
- E26-04: SKIPPED test with OK footer rejected (evaluates INTEGRITY_REJECTED).
- E26-09: Printed method differing from qualified method raises ValueError.
- E26-12: Truncated wrapped test ID preceding valid footer raises ValueError.
- E26-19: CLI boundary enforcement rejecting junction escape path.
- E26-21: E24 requirement matrix missing scenario ID raises ValueError.
- E26-22: E24 requirement matrix duplicate scenario ID raises ValueError.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from project_state.tools.acceptance_evidence import (
    AcceptanceEvidenceEngineV2,
    validate_output_dir,
)
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestE26Traceability(unittest.TestCase):
    """Test suite closing confirmed traceability gaps from predecessor TZ-0026."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.staging_base = cls.project_root / "outputs" / "staging" / "test_e26_traceability"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.owned_fixtures: set[Path] = set()

        cls.tmp_base = Path(tempfile.mkdtemp(prefix="run_", dir=cls.staging_base))
        cls.owned_fixtures.add(cls.tmp_base)

        cls.engine = AcceptanceEvidenceEngineV2(project_root=cls.project_root)

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "owned_fixtures"):
            for child in list(cls.owned_fixtures):
                if child.exists():
                    safe_clean_child_fixture(
                        child_dir=child,
                        approved_parent=cls.staging_base,
                    )

    def test_e26_trace_01_skipped_test_with_ok_footer_rejected(self) -> None:
        """E26-04: SKIPPED test in log paired with OK footer receives INTEGRITY_REJECTED verdict."""
        sample_log = """test_one (module.Class.test_one) ... ok
test_two (module.Class.test_two) ... skipped 'reason'

----------------------------------------------------------------------
Ran 2 tests in 0.100s

OK (skipped=1)
"""
        parsed = self.engine.parse_log_text(sample_log)
        self.assertEqual(parsed["skipped"], 1)
        self.assertEqual(parsed["final_status"], "OK")
        self.assertEqual(parsed["integrity_verdict"], "INTEGRITY_REJECTED")
        self.assertNotEqual(parsed["integrity_verdict"], "INTEGRITY_VERIFIED")

    def test_e26_trace_02_e26_09_printed_method_mismatch_documented_as_gap(self) -> None:
        """E26-09: Remediated in TZ-0031; engine now rejects printed vs qualified method contradiction fail-closed."""
        sample_log = """test_printed_name (module.Class.test_qualified_different) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.050s

OK
"""
        # Remediated in TZ-0031: Engine rejects method mismatch with ValueError
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(sample_log)
        self.assertIn("Method identity contradiction", str(ctx.exception))

    def test_e26_trace_03_truncated_wrapped_test_id_with_valid_footer_rejected(self) -> None:
        """E26-12: Truncated wrapped test ID line followed by valid footer raises ValueError on count mismatch."""
        sample_log = """test_valid (module.Class.test_valid) ... ok
test_incomplete_wrapped (module.Class.incomplete_

----------------------------------------------------------------------
Ran 2 tests in 0.100s

OK
"""
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(sample_log)
        self.assertIn("Test count mismatch", str(ctx.exception))

    def test_e26_trace_04_output_path_junction_escape_rejected(self) -> None:
        """E26-19: CLI boundary rejects output path resolving outside project root via traversal/escape."""
        escape_dir = self.project_root.parent / "escape_attempt_out"
        with self.assertRaises(PermissionError) as ctx:
            validate_output_dir(escape_dir, self.project_root)
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", str(ctx.exception))

    def test_e26_trace_05_e24_matrix_missing_scenario_id_rejected(self) -> None:
        """E26-21: Reconciling E24 matrix with a missing scenario ID raises ValueError."""
        # Create synthetic 27-record matrix (missing E24-28)
        synthetic_records = [
            {"scenario_id": f"E24-{i:02d}", "status": "DIRECTLY_COVERED"}
            for i in range(1, 28)
        ]
        synth_file = self.tmp_base / "synth_e24_missing.json"
        synth_file.write_text(json.dumps({"requirements": synthetic_records}), encoding="utf-8")

        with self.assertRaises(ValueError) as ctx:
            self.engine.reconcile_e24_matrix(source_path=synth_file)
        self.assertIn("Expected 28 scenarios", str(ctx.exception))

    def test_e26_trace_06_e24_matrix_duplicate_scenario_id_rejected(self) -> None:
        """E26-22: Reconciling E24 matrix with duplicate scenario IDs raises ValueError."""
        # 28 records, but E24-01 is duplicated and E24-28 is omitted
        synthetic_records = [
            {"scenario_id": f"E24-{i:02d}", "status": "DIRECTLY_COVERED"}
            for i in range(1, 28)
        ]
        synthetic_records.append({"scenario_id": "E24-01", "status": "DIRECTLY_COVERED"})
        synth_file = self.tmp_base / "synth_e24_duplicate.json"
        synth_file.write_text(json.dumps({"requirements": synthetic_records}), encoding="utf-8")

        with self.assertRaises(ValueError) as ctx:
            self.engine.reconcile_e24_matrix(source_path=synth_file)
        self.assertIn("E24 scenario ID mismatch", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
