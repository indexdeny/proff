# -*- coding: utf-8 -*-
"""Unit tests for Acceptance Evidence Engine v2.0.0 (Fail-Closed Hardening).

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Task: TZ-0026-fail-closed-acceptance-evidence-hardening

Verifies:
- F26-01: FAILED runs receive INTEGRITY_REJECTED verdict (E26-01).
- F26-02: Contradictory individual test outcomes vs footer status rejected (E26-02, E26-03, E26-08).
- F26-05: E24 requirement matrix dynamic summary recomputation (E26-20).
- F26-06: Unconcluded test entries before footer rejected (E26-05, E26-06).
- Known trailing non-test notes allowlist filtered cleanly.
- Duplicate test IDs and footers rejected (E26-07, E26-10).
- UTF-16LE valid logs parsed cleanly and unsupported encodings rejected (E26-11, E26-13).
- Security reference registry execution audit (E26-23).
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from project_state.tools.acceptance_evidence import (
    AcceptanceEvidenceEngineV2,
    ENGINE_VERSION,
)
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestAcceptanceEvidenceV2(unittest.TestCase):
    """Test suite validating fail-closed parsing and evidence assurance in v2.0.0."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.engine = AcceptanceEvidenceEngineV2(project_root=cls.project_root)
        cls.staging_base = cls.project_root / "outputs" / "staging" / "v2_unit_tests"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.owned_fixtures: set[Path] = set()

        cls.tmp_base = Path(tempfile.mkdtemp(prefix="run_", dir=cls.staging_base))
        cls.owned_fixtures.add(cls.tmp_base)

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
    # 1. Fail-Closed Verdict & Outcome Reconciliation (F26-01 & F26-02)
    # =========================================================================

    def test_e26_v2_01_synthetic_failed_run_receives_rejected_verdict(self) -> None:
        """E26-01 & F26-01: A test log containing failures evaluates to INTEGRITY_REJECTED."""
        failed_log = """test_one (pkg.Module.test_one) ... FAIL
test_two (pkg.Module.test_two) ... ok

----------------------------------------------------------------------
Ran 2 tests in 0.120s

FAILED (failures=1)
"""
        res = self.engine.parse_log_text(failed_log)
        self.assertEqual(res["final_status"], "FAILED")
        self.assertEqual(res["failures"], 1)
        self.assertEqual(res["integrity_verdict"], "INTEGRITY_REJECTED")

    def test_e26_v2_02_contradictory_fail_test_with_ok_footer_rejected(self) -> None:
        """E26-02 & F26-02: Individual FAIL outcome paired with fake OK footer raises ValueError."""
        contradictory_log = """test_one (pkg.Module.test_one) ... FAIL

----------------------------------------------------------------------
Ran 1 test in 0.050s

OK
"""
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(contradictory_log)
        self.assertIn("Contradictory test outcomes", str(ctx.exception))
        self.assertIn("individual failures/errors present but footer asserts OK", str(ctx.exception))

    def test_e26_v2_03_contradictory_error_test_with_ok_footer_rejected(self) -> None:
        """E26-03 & F26-02: Individual ERROR outcome paired with fake OK footer raises ValueError."""
        contradictory_log = """test_one (pkg.Module.test_one) ... ERROR

----------------------------------------------------------------------
Ran 1 test in 0.050s

OK
"""
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(contradictory_log)
        self.assertIn("Contradictory test outcomes", str(ctx.exception))

    def test_e26_v2_04_contradictory_all_pass_with_failed_footer_rejected(self) -> None:
        """E26-08: All tests PASS paired with FAILED footer marker raises ValueError."""
        contradictory_log = """test_one (pkg.Module.test_one) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.050s

FAILED (failures=1)
"""
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(contradictory_log)
        self.assertIn("Contradictory test outcomes", str(ctx.exception))
        self.assertIn("all individual tests passed but footer asserts FAILED", str(ctx.exception))

    # =========================================================================
    # 2. Unconcluded Test Entry Rejection (F26-06)
    # =========================================================================

    def test_e26_v2_05_unconcluded_test_entry_before_footer_rejected(self) -> None:
        """E26-05 & F26-06: Unconcluded test entry preceding footer raises ValueError."""
        unconcluded_log = """test_one (pkg.Module.test_one) ... ok
test_two (pkg.Module.test_two) ... 

----------------------------------------------------------------------
Ran 1 test in 0.050s

OK
"""
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(unconcluded_log)
        self.assertIn("Unconcluded test entry detected", str(ctx.exception))

    def test_e26_v2_06_unconcluded_test_entry_at_eof_rejected(self) -> None:
        """E26-05 & F26-06: Unconcluded test entry at EOF raises ValueError."""
        unconcluded_log = """test_one (pkg.Module.test_one) ... """
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(unconcluded_log)
        self.assertIn("Unconcluded test entry detected", str(ctx.exception))

    def test_e26_v2_07_test_after_footer_rejected(self) -> None:
        """E26-06: Test entry appearing after footer raises ValueError."""
        extraneous_log = """test_one (pkg.Module.test_one) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.050s

OK

test_extra (pkg.Module.test_extra) ... ok
"""
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(extraneous_log)
        self.assertIn("Extraneous test entry detected after footer", str(ctx.exception))

    # =========================================================================
    # 3. Allowlist Diagnostic Filtering & Edge Cases
    # =========================================================================

    def test_e26_v2_08_trailing_allowlist_diagnostic_notes_handled_cleanly(self) -> None:
        """Allowlisted diagnostic note is preserved in notes and excluded from test records."""
        diag_log = """test_one (pkg.Module.test_one) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.050s

OK

[NOTE] NTFS junction creation restricted by OS permissions; physical test = NOT_VERIFIED
"""
        res = self.engine.parse_log_text(diag_log)
        self.assertEqual(res["parsed_test_count"], 1)
        self.assertEqual(res["integrity_verdict"], "INTEGRITY_VERIFIED")
        self.assertEqual(len(res["diagnostics_notes"]), 1)
        self.assertIn("NTFS junction creation restricted", res["diagnostics_notes"][0])

    def test_e26_v2_09_duplicate_footer_markers_rejected(self) -> None:
        """E26-07: Duplicate footer blocks raise ValueError."""
        dup_footer_log = """test_one (pkg.Module.test_one) ... ok

----------------------------------------------------------------------
Ran 1 test in 0.050s

Ran 1 test in 0.050s

OK
"""
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(dup_footer_log)
        self.assertIn("Duplicate footer markers detected", str(ctx.exception))

    def test_e26_v2_10_duplicate_qualified_test_id_rejected(self) -> None:
        """E26-10: Duplicate qualified test IDs raise ValueError."""
        dup_id_log = """test_one (pkg.Module.test_one) ... ok
test_one (pkg.Module.test_one) ... ok

----------------------------------------------------------------------
Ran 2 tests in 0.050s

OK
"""
        with self.assertRaises(ValueError) as ctx:
            self.engine.parse_log_text(dup_id_log)
        self.assertIn("Duplicate test IDs detected", str(ctx.exception))

    # =========================================================================
    # 4. Encoding Handling (E26-11 & E26-13)
    # =========================================================================

    def test_e26_v2_11_utf16le_with_bom_parsed_cleanly(self) -> None:
        """E26-11: UTF-16LE log with BOM is correctly detected, decoded, and parsed."""
        sample_text = "test_one (pkg.Module.test_one) ... ok\n\n----------------------------------------------------------------------\nRan 1 test in 0.050s\n\nOK\n"
        log_file = self.tmp_base / "utf16le_sample.log"
        # Prepend explicit UTF-16LE BOM
        log_file.write_bytes(b"\xff\xfe" + sample_text.encode("utf-16le"))

        text, encoding, sha256_hash = self.engine.read_raw_log(log_file)
        self.assertEqual(encoding, "utf-16le")
        self.assertIn("Ran 1 test", text)

        parsed = self.engine.parse_log_text(text)
        self.assertEqual(parsed["parsed_test_count"], 1)
        self.assertEqual(parsed["integrity_verdict"], "INTEGRITY_VERIFIED")

    def test_e26_v2_12_unsupported_binary_encoding_rejected(self) -> None:
        """E26-13: Arbitrary invalid binary data raises ValueError on read."""
        bin_file = self.tmp_base / "corrupt_binary.log"
        # Write bytes that fail both utf-8 and utf-16 decode (invalid start byte and truncated surrogate)
        bin_file.write_bytes(b"\x80\x81\x82\x83\x00\xd8")

        with self.assertRaises(ValueError) as ctx:
            self.engine.read_raw_log(bin_file)
        self.assertIn("Unsupported or malformed binary encoding", str(ctx.exception))

    # =========================================================================
    # 5. E24 Dynamic Summary Recomputation (F26-05 & E26-20)
    # =========================================================================

    def test_e26_v2_13_e24_dynamic_summary_recomputed_and_flags_mismatch(self) -> None:
        """E26-20 & F26-05: Recomputed summary yields 19 directly covered and flags SOURCE_SUMMARY_MISMATCH."""
        e24_data = self.engine.reconcile_e24_matrix()
        self.assertEqual(e24_data["total_requirements"], 28)

        summary = e24_data["summary"]
        self.assertEqual(summary["directly_covered_count"], 19)
        self.assertEqual(summary["partially_covered_count"], 3)
        self.assertEqual(summary["documentary_only_count"], 3)
        self.assertEqual(summary["residual_gap_count"], 3)
        self.assertEqual(summary["not_verified_count"], 0)

        # Check anomaly reporting
        anomaly = e24_data.get("reconciliation_anomaly")
        self.assertIsNotNone(anomaly)
        self.assertEqual(anomaly["status"], "SOURCE_SUMMARY_MISMATCH")
        self.assertEqual(anomaly["source_declared_directly_covered"], 18)
        self.assertEqual(anomaly["actual_record_directly_covered"], 19)
        self.assertEqual(anomaly["source_declared_documentary_only"], 4)
        self.assertEqual(anomaly["actual_record_documentary_only"], 3)

    # =========================================================================
    # 6. Security Reference Registry Audit (E26-23)
    # =========================================================================

    def test_e26_v2_14_security_registry_reconciles_12_implemented_4_deferred(self) -> None:
        """E26-23: Security reference audit verifies 12 implemented and 4 deferred requirements."""
        sec_data = self.engine.audit_security_references()
        self.assertEqual(sec_data["total_requirements_count"], 16)
        self.assertEqual(sec_data["implemented_requirements_count"], 12)
        self.assertEqual(sec_data["deferred_requirements_count"], 4)
        self.assertEqual(sec_data["historical_gaps_tracked"], ["GAP-E21-01"])


if __name__ == "__main__":
    unittest.main()
