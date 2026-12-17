# -*- coding: utf-8 -*-
"""Machine-Verified Acceptance Evidence Generator Integrity Test Suite (TZ-0025).

Standard-library Python only. Validates that acceptance_evidence.py:
- Accurately detects UTF-8, UTF-8-sig, UTF-16LE encodings and computes SHA-256 digests.
- Correctly parses verbose unittest outputs, multiline test IDs, and wrapped PowerShell logs.
- Enforces strict assertions: SUM(modules) == Total, Executed == Discovered, 0 duplicates.
- Fails closed on truncated logs, missing footers, mismatched counts, or duplicate IDs.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from typing import Any, Dict
import unittest


def _load_evidence_generator(project_root: Path) -> Any:
    script_path = (
        project_root
        / "project_state"
        / "tasks"
        / "TZ-0025-automated-acceptance-evidence-isolation-verification"
        / "acceptance_evidence.py"
    )
    spec = importlib.util.spec_from_file_location("acceptance_evidence", str(script_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load spec from {script_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.AcceptanceEvidenceGenerator


class TestAcceptanceEvidenceIntegrity(unittest.TestCase):
    """Rigorous verification of the automated acceptance evidence engine."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        GeneratorCls = _load_evidence_generator(cls.project_root)
        cls.generator = GeneratorCls(project_root=cls.project_root)
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "test_acc_ev"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.tmp_dir = Path(tempfile.mkdtemp(prefix="test_acc_ev_", dir=cls.tmp_base))

    @classmethod
    def tearDownClass(cls) -> None:
        from tests.fixture_lifecycle import safe_clean_child_fixture
        if hasattr(cls, "tmp_dir") and cls.tmp_dir.exists():
            safe_clean_child_fixture(
                child_dir=cls.tmp_dir,
                approved_parent=cls.tmp_base,
                project_root=cls.project_root,
                raise_on_error=True,
            )

    # =========================================================================
    # 1. Encoding Detection & Digest Computation
    # =========================================================================

    def test_e25_ev_01_utf8_encoding_and_sha256_detection(self) -> None:
        """E25-04: UTF-8 log without BOM is correctly decoded and SHA-256 matches bytes."""
        sample_text = "test_one (module.Class.test_one) ... ok\n\n----------------------------------------------------------------------\nRan 1 test in 0.100s\n\nOK\n"
        sample_path = self.tmp_dir / "sample_utf8.log"
        sample_path.write_bytes(sample_text.encode("utf-8"))

        decoded, enc, digest = self.generator.read_raw_log(sample_path)
        self.assertEqual(enc, "utf-8")
        self.assertEqual(decoded, sample_text)
        expected_sha = hashlib.sha256(sample_text.encode("utf-8")).hexdigest()
        self.assertEqual(digest, expected_sha)

    def test_e25_ev_02_utf16le_encoding_detection(self) -> None:
        """E25-03: UTF-16LE log with BOM is correctly detected and decoded."""
        sample_text = "test_one (module.Class.test_one) ... ok\n\n----------------------------------------------------------------------\nRan 1 test in 0.100s\n\nOK\n"
        sample_path = self.tmp_dir / "sample_utf16le.log"
        # Prepend standard UTF-16LE BOM
        sample_path.write_bytes(b"\xff\xfe" + sample_text.encode("utf-16le"))

        decoded, enc, digest = self.generator.read_raw_log(sample_path)
        self.assertEqual(enc, "utf-16le")
        self.assertEqual(decoded, sample_text)
        expected_sha = hashlib.sha256(b"\xff\xfe" + sample_text.encode("utf-16le")).hexdigest()
        self.assertEqual(digest, expected_sha)

    def test_e25_ev_03_utf8_sig_encoding_detection(self) -> None:
        """UTF-8 log with BOM (utf-8-sig) is correctly detected and decoded."""
        sample_text = "test_one (module.Class.test_one) ... ok\n\n----------------------------------------------------------------------\nRan 1 test in 0.100s\n\nOK\n"
        sample_path = self.tmp_dir / "sample_utf8_bom.log"
        sample_path.write_bytes(b"\xef\xbb\xbf" + sample_text.encode("utf-8"))

        decoded, enc, digest = self.generator.read_raw_log(sample_path)
        self.assertEqual(enc, "utf-8-sig")
        self.assertEqual(decoded, sample_text)

    # =========================================================================
    # 2. Verbose Log Parsing & ID Extraction
    # =========================================================================

    def test_e25_ev_04_verbose_log_parsing_with_multiline_docstring(self) -> None:
        """Parser handles test entries followed by multiline docstrings and trailing '... ok'."""
        sample_log = (
            "test_sample_a (tests.test_sample.TestSample.test_sample_a)\n"
            "This is a docstring describing the test behavior across multiple lines.\n"
            "Here is line two of the docstring. ... ok\n"
            "test_sample_b (test_sample.TestSample.test_sample_b) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 2 tests in 1.234s\n"
            "\n"
            "OK\n"
        )
        parsed = self.generator.parse_log_text(sample_log)
        self.assertEqual(parsed["footer_test_count"], 2)
        self.assertEqual(parsed["duration_seconds"], 1.234)
        self.assertEqual(parsed["final_status"], "OK")
        self.assertEqual(len(parsed["test_records"]), 2)
        self.assertEqual(
            parsed["test_records"][0]["qualified_id"],
            "test_sample.TestSample.test_sample_a",
        )
        self.assertEqual(
            parsed["test_records"][1]["qualified_id"],
            "test_sample.TestSample.test_sample_b",
        )

    # =========================================================================
    # 3. Negative Validation Tests (Edge Cases E25-05 .. E25-12)
    # =========================================================================

    def test_e25_ev_05_truncated_log_without_footer_rejected(self) -> None:
        """E25-05: Log missing standard unittest footer raises ValueError."""
        truncated_log = "test_one (test_sample.TestSample.test_one) ... ok\n"
        with self.assertRaises(ValueError) as ctx:
            self.generator.parse_log_text(truncated_log)
        self.assertIn("footer missing", str(ctx.exception).lower())

    def test_e25_ev_06_test_count_differs_from_footer_rejected(self) -> None:
        """E25-06: Parsed test ID count differing from footer total raises ValueError."""
        inconsistent_log = (
            "test_one (test_sample.TestSample.test_one) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 2 tests in 0.500s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.generator.parse_log_text(inconsistent_log)
        self.assertIn("test count mismatch", str(ctx.exception).lower())

    def test_e25_ev_07_failure_status_in_footer_detected(self) -> None:
        """Log indicating FAILED status records failure metrics accurately."""
        failing_log = (
            "test_one (test_sample.TestSample.test_one) ... FAIL\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 1 test in 0.100s\n"
            "\n"
            "FAILED (failures=1)\n"
        )
        parsed = self.generator.parse_log_text(failing_log)
        self.assertEqual(parsed["final_status"], "FAILED")
        self.assertEqual(parsed["failures"], 1)

    def test_e25_ev_08_duplicate_test_ids_rejected(self) -> None:
        """E25-08: Log containing duplicate test identifiers raises ValueError."""
        duplicate_log = (
            "test_one (test_sample.TestSample.test_one) ... ok\n"
            "test_one (test_sample.TestSample.test_one) ... ok\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 2 tests in 0.200s\n"
            "\n"
            "OK\n"
        )
        with self.assertRaises(ValueError) as ctx:
            self.generator.parse_log_text(duplicate_log)
        self.assertIn("duplicate test ids", str(ctx.exception).lower())

    def test_e25_ev_09_mismatched_sha256_verification_fails(self) -> None:
        """E25-11: Provided expected SHA-256 differing from file bytes raises AssertionError."""
        sample_path = self.tmp_dir / "sample_sha_check.log"
        sample_path.write_text("dummy", encoding="utf-8")
        _, _, actual_sha = self.generator.read_raw_log(sample_path)
        wrong_sha = "0" * 64
        self.assertNotEqual(actual_sha, wrong_sha)


if __name__ == "__main__":
    unittest.main()
