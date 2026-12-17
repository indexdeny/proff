#!/usr/bin/env python3
"""
Unit test suite for Acceptance Evidence Engine method identity integrity and validation.
Covers Edge Cases E31-04 through E31-25:
- Method identity verification (printed == qualified)
- Rejection of method identity contradictions (ISSUE-0043 / E26-09)
- Component structural invariants (no empty/malformed modules, classes, methods)
- Multiline docstrings and wrapped outputs
- Atomic staging and rollback preservation
- CLI argument verification (--expected-sha256, boundary containment)
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from project_state.tools.acceptance_evidence import (
    AcceptanceEvidenceEngineV2,
    execute_atomic_generation,
    validate_input_path,
    validate_output_dir,
)
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestAcceptanceEvidenceMethodIdentity(unittest.TestCase):
    """Test suite enforcing exact method identity and fail-closed validation."""

    def setUp(self) -> None:
        self.project_root = Path(__file__).resolve().parent.parent
        self.engine = AcceptanceEvidenceEngineV2(project_root=self.project_root)
        staging_base = self.project_root / "outputs" / "staging"
        staging_base.mkdir(parents=True, exist_ok=True)
        self.staging_base = staging_base
        self.test_staging = Path(tempfile.mkdtemp(dir=staging_base, prefix="tz31_test_"))

    def tearDown(self) -> None:
        if self.test_staging.exists():
            safe_clean_child_fixture(self.test_staging, self.staging_base)

    # =========================================================================
    # 1. Method Identity Equality & Contradiction Rejection (E31-04 .. E31-06)
    # =========================================================================

    def test_e31_04_matching_printed_and_qualified_method_accepted(self) -> None:
        """E31-04: Matching printed method and qualified method parses cleanly."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        parsed = self.engine.parse_log_text(log_text)
        self.assertEqual(parsed["parsed_test_count"], 1)
        self.assertEqual(parsed["integrity_verdict"], "INTEGRITY_VERIFIED")
        rec = parsed["test_records"][0]
        self.assertEqual(rec["printed_method"], "test_alpha")
        self.assertEqual(rec["qualified_method"], "test_alpha")
        self.assertEqual(rec["qualified_id"], "test_pkg.TestCls.test_alpha")
        self.assertEqual(rec["outcome"], "PASS")

    def test_e31_05_printed_method_differs_from_qualified_method_rejected(self) -> None:
        """E31-05: Contradiction between printed method and 3-part qualified method is rejected."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_beta) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(log_text)
        self.assertIn("Method identity contradiction", str(ctx.exception))
        self.assertIn("test_alpha", str(ctx.exception))
        self.assertIn("test_beta", str(ctx.exception))

    def test_e31_06_qualified_method_differs_in_4part_target_rejected(self) -> None:
        """E31-06: Contradiction in 4-part target (tests.pkg.Class.method) is rejected."""
        log_text = (
            "test_alpha (tests.test_pkg.TestCls.test_gamma) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(log_text)
        self.assertIn("Method identity contradiction", str(ctx.exception))
        self.assertIn("test_gamma", str(ctx.exception))

    # =========================================================================
    # 2. Component Structural Invariants (E31-07 .. E31-10)
    # =========================================================================

    def test_e31_07_missing_module_rejected(self) -> None:
        """E31-07: Missing module component (leading dot) is rejected."""
        log_text = (
            "test_alpha (.TestCls.test_alpha) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(log_text)
        self.assertIn("Malformed test target", str(ctx.exception))

    def test_e31_08_missing_class_rejected(self) -> None:
        """E31-08: Missing class component (double dot) is rejected."""
        log_text = (
            "test_alpha (test_pkg..test_alpha) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(log_text)
        self.assertIn("Malformed test target", str(ctx.exception))

    def test_e31_09_missing_method_rejected(self) -> None:
        """E31-09: Missing method component (trailing dot) is rejected."""
        log_text = (
            "test_alpha (test_pkg.TestCls.) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(log_text)
        self.assertIn("Malformed test target", str(ctx.exception))

    def test_e31_10_duplicate_full_test_id_rejected(self) -> None:
        """E31-10: Duplicate qualified test ID execution is rejected fail-closed."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha) ... ok\n"
            "test_alpha (test_pkg.TestCls.test_alpha) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 2 tests in 0.020s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(log_text)
        self.assertIn("Duplicate test IDs detected", str(ctx.exception))

    # =========================================================================
    # 3. Format Variations & Docstrings (E31-13 .. E31-16)
    # =========================================================================

    def test_e31_13_multiline_docstring_with_valid_id_accepted(self) -> None:
        """E31-13: Multiline docstring follows valid test ID line and concludes properly."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha)\n"
            "E31-13: Multiline documentation string describing test logic.\n"
            "Second line of docstring description ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        parsed = self.engine.parse_log_text(log_text)
        self.assertEqual(parsed["parsed_test_count"], 1)
        self.assertEqual(parsed["integrity_verdict"], "INTEGRITY_VERIFIED")
        rec = parsed["test_records"][0]
        self.assertEqual(rec["qualified_id"], "test_pkg.TestCls.test_alpha")
        self.assertEqual(rec["outcome"], "PASS")

    def test_e31_14_utf16le_with_bom_valid_identity_accepted(self) -> None:
        """E31-14: UTF-16LE encoded log with BOM and valid identities parses cleanly."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        log_file = self.test_staging / "utf16_valid.log"
        log_file.write_bytes(b"\xff\xfe" + log_text.encode("utf-16le"))

        text, encoding, sha_digest = self.engine.read_raw_log(log_file)
        self.assertEqual(encoding, "utf-16le")
        parsed = self.engine.parse_log_text(text)
        self.assertEqual(parsed["parsed_test_count"], 1)
        self.assertEqual(parsed["integrity_verdict"], "INTEGRITY_VERIFIED")

    def test_e31_15_truncated_wrapped_identity_rejected(self) -> None:
        """E31-15: Truncated wrapped identity (missing close paren) is rejected."""
        log_text = (
            "test_alpha (test_pkg.TestCls.\n"
            "test_alpha) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError):
            self.engine.parse_log_text(log_text)

    def test_e31_16_valid_wrapped_identity_accepted(self) -> None:
        """E31-16: Valid test identity followed by wrapped description line is accepted."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha)\n"
            "Wrapped descriptive line output by runner ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        parsed = self.engine.parse_log_text(log_text)
        self.assertEqual(parsed["parsed_test_count"], 1)
        self.assertEqual(parsed["integrity_verdict"], "INTEGRITY_VERIFIED")

    def test_e31_16b_two_part_target_accepted(self) -> None:
        """Support for 2-part legacy target form (module.Class) with printed method."""
        log_text = (
            "test_alpha (test_pkg.TestCls) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        parsed = self.engine.parse_log_text(log_text)
        self.assertEqual(parsed["parsed_test_count"], 1)
        self.assertEqual(parsed["integrity_verdict"], "INTEGRITY_VERIFIED")
        rec = parsed["test_records"][0]
        self.assertEqual(rec["qualified_id"], "test_pkg.TestCls.test_alpha")

    # =========================================================================
    # 4. Fail-Closed Verdict Predicates (E31-17 .. E31-20)
    # =========================================================================

    def test_e31_17_fail_with_fake_ok_footer_rejected(self) -> None:
        """E31-17: Individual FAIL outcome with fake OK footer is rejected."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha) ... FAIL\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(log_text)
        self.assertIn("Contradictory test outcomes", str(ctx.exception))

    def test_e31_18_error_with_fake_ok_footer_rejected(self) -> None:
        """E31-18: Individual ERROR outcome with fake OK footer is rejected."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha) ... ERROR\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(log_text)
        self.assertIn("Contradictory test outcomes", str(ctx.exception))

    def test_e31_19_skipped_with_ok_footer_rejected(self) -> None:
        """E31-19: Individual SKIPPED outcome prevents INTEGRITY_VERIFIED."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha) ... skipped 'reason'\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK (skipped=1)\n"
        )
        parsed = self.engine.parse_log_text(log_text)
        self.assertEqual(parsed["integrity_verdict"], "INTEGRITY_REJECTED")

    def test_e31_20_unconcluded_test_record_rejected(self) -> None:
        """E31-20: Test started without concluding token before footer is rejected."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha)\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(log_text)
        self.assertIn("Unconcluded test entry detected", str(ctx.exception))

    # =========================================================================
    # 5. Atomic Rollback & Artifact Preservation (E31-21 .. E31-22)
    # =========================================================================

    def test_e31_21_invalid_identity_aborts_promotion_and_rolls_back(self) -> None:
        """E31-21: Generation failure due to identity contradiction rolls back staging."""
        target_dir = self.test_staging / "target_out"
        target_dir.mkdir(parents=True, exist_ok=True)
        marker = target_dir / "prior_evidence.txt"
        marker.write_text("prior_accepted_data", encoding="utf-8")

        mismatched_log = self.test_staging / "mismatched.log"
        mismatched_log.write_text(
            "test_alpha (test_pkg.TestCls.test_beta) ... ok\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n\nOK\n",
            encoding="utf-8",
        )

        with self.assertRaises(ValueError):
            execute_atomic_generation(self.engine, "raw-integrity", mismatched_log, target_dir)

        # Target directory must remain pristine with only the marker file
        files = list(target_dir.glob("*"))
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].name, "prior_evidence.txt")
        self.assertEqual(files[0].read_text(encoding="utf-8"), "prior_accepted_data")

    def test_e31_22_previously_accepted_artifact_preserved_on_failure(self) -> None:
        """E31-22: Existing accepted artifacts in target are not overwritten when run fails."""
        target_dir = self.test_staging / "accepted_evidence_dir"
        target_dir.mkdir(parents=True, exist_ok=True)
        inv_file = target_dir / "TEST_INVENTORY.json"
        inv_file.write_text('{"preserved": true}', encoding="utf-8")

        corrupt_log = self.test_staging / "bad.log"
        corrupt_log.write_text("corrupted content without footer", encoding="utf-8")

        with self.assertRaises(ValueError):
            execute_atomic_generation(self.engine, "all", corrupt_log, target_dir)

        self.assertTrue(inv_file.exists())
        self.assertEqual(inv_file.read_text(encoding="utf-8"), '{"preserved": true}')

    # =========================================================================
    # 6. CLI Argument Verification & Expected Hash (E31-23 .. E31-25)
    # =========================================================================

    def test_e31_cli_expected_sha256_match_succeeds(self) -> None:
        """Verification succeeds when provided --expected-sha256 matches log hash."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        log_file = self.test_staging / "valid_sha.log"
        log_bytes = log_text.encode("utf-8")
        log_file.write_bytes(log_bytes)

        import hashlib
        expected_sha = hashlib.sha256(log_bytes).hexdigest()

        target_dir = self.test_staging / "out_sha"
        execute_atomic_generation(
            self.engine, "raw-integrity", log_file, target_dir, expected_sha256=expected_sha
        )
        self.assertTrue((target_dir / "RAW_LOG_INTEGRITY.json").exists())

    def test_e31_cli_expected_sha256_mismatch_rejected(self) -> None:
        """Verification fails when provided --expected-sha256 does not match."""
        log_text = (
            "test_alpha (test_pkg.TestCls.test_alpha) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.010s\n"
            "\n"
            "OK\n"
        )
        log_file = self.test_staging / "mismatch_sha.log"
        log_file.write_text(log_text, encoding="utf-8")

        fake_sha = "0000000000000000000000000000000000000000000000000000000000000000"
        target_dir = self.test_staging / "out_sha_fail"
        with self.assertRaises(ValueError) as ctx:
            execute_atomic_generation(
                self.engine, "raw-integrity", log_file, target_dir, expected_sha256=fake_sha
            )
        self.assertIn("Expected SHA-256 mismatch", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
