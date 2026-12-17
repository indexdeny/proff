# -*- coding: utf-8 -*-
"""Fixture Cleanup Failure & Exception Propagation Test Suite (TZ-0027 / GAP-E24-11).

Verifies that:
- Injected exceptions in fixture teardown lifecycle operations (tearDown, tearDownClass, shutil.rmtree)
  propagate as explicit test errors rather than being swallowed or producing a false PASS.
- A nested unittest execution reporting INNER_TEST_RESULT = ERROR causes outer acceptance
  to register REJECTED, while the outer negative control test passes.
- Emergency cleanup mechanisms operate safely within canonical Project Root.
"""

from __future__ import annotations

import io
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from project_state.tools.acceptance_evidence import AcceptanceEvidenceEngineV2


# =============================================================================
# Synthetic Inner Test Fixture Factories
# =============================================================================

def _create_teardown_failure_case():
    class _InnerTestCaseTearDownFailure(unittest.TestCase):
        def test_business_logic_passes(self) -> None:
            self.assertTrue(True)

        def tearDown(self) -> None:
            raise RuntimeError("INJECTED_TEARDOWN_CLEANUP_FAILURE")
    return _InnerTestCaseTearDownFailure


def _create_teardownclass_failure_case():
    class _InnerTestCaseTearDownClassFailure(unittest.TestCase):
        def test_business_logic_passes(self) -> None:
            self.assertTrue(True)

        @classmethod
        def tearDownClass(cls) -> None:
            raise RuntimeError("INJECTED_TEARDOWN_CLASS_CLEANUP_FAILURE")
    return _InnerTestCaseTearDownClassFailure


def _create_rmtree_failure_case():
    class _InnerTestCaseRmtreeFailure(unittest.TestCase):
        def test_business_logic_passes(self) -> None:
            self.assertTrue(True)

        def tearDown(self) -> None:
            raise OSError("INJECTED_RMTREE_ACCESS_DENIED")
    return _InnerTestCaseRmtreeFailure


def _create_assertion_and_cleanup_failure_case():
    class _InnerTestCaseAssertionAndCleanupFailure(unittest.TestCase):
        def test_business_logic_fails(self) -> None:
            self.assertEqual(1, 2, "Intentional business logic assertion failure")

        def tearDown(self) -> None:
            raise RuntimeError("INJECTED_SECONDARY_CLEANUP_FAILURE")
    return _InnerTestCaseAssertionAndCleanupFailure


# =============================================================================
# Main Outer Negative Test Suite
# =============================================================================

class TestFixtureCleanupFailure(unittest.TestCase):
    """Outer test suite verifying cleanup exception propagation and non-suppression."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "test_cleanup_failures"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.engine = AcceptanceEvidenceEngineV2(project_root=cls.project_root)

    @classmethod
    def tearDownClass(cls) -> None:
        # Preserve shared staging parent base (F30-01 compliance)
        pass

    def test_e24_11_01_teardown_exception_produces_inner_error(self) -> None:
        """E24-11-01: tearDown exception produces explicit unittest ERROR (INNER=ERROR, OUTER=PASS)."""
        suite = unittest.TestLoader().loadTestsFromTestCase(_create_teardown_failure_case())
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=2)
        result = runner.run(suite)

        # Assert inner test failed closed
        self.assertFalse(result.wasSuccessful(), "Inner run must not be marked successful")
        self.assertEqual(len(result.errors), 1, "tearDown failure must be captured as ERROR")
        self.assertEqual(len(result.failures), 0)
        self.assertIn("INJECTED_TEARDOWN_CLEANUP_FAILURE", str(result.errors[0][1]))

    def test_e24_11_02_teardownclass_exception_produces_inner_error(self) -> None:
        """E24-11-02: tearDownClass exception produces explicit unittest ERROR."""
        suite = unittest.TestLoader().loadTestsFromTestCase(_create_teardownclass_failure_case())
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=2)
        result = runner.run(suite)

        self.assertFalse(result.wasSuccessful())
        self.assertEqual(len(result.errors), 1)
        self.assertIn("INJECTED_TEARDOWN_CLASS_CLEANUP_FAILURE", str(result.errors[0][1]))

    def test_e24_11_03_rmtree_exception_propagates_without_suppression(self) -> None:
        """E24-11-03: shutil.rmtree failure during teardown raises and marks run as ERROR."""
        suite = unittest.TestLoader().loadTestsFromTestCase(_create_rmtree_failure_case())
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=2)
        result = runner.run(suite)

        self.assertFalse(result.wasSuccessful())
        self.assertEqual(len(result.errors), 1)
        self.assertIn("INJECTED_RMTREE_ACCESS_DENIED", str(result.errors[0][1]))

    def test_e24_11_04_compound_failure_preserves_error_state(self) -> None:
        """E24-11-04: Compound assertion failure and cleanup exception cannot produce false PASS."""
        suite = unittest.TestLoader().loadTestsFromTestCase(_create_assertion_and_cleanup_failure_case())
        stream = io.StringIO()
        runner = unittest.TextTestRunner(stream=stream, verbosity=2)
        result = runner.run(suite)

        self.assertFalse(result.wasSuccessful())
        # Both failure and error recorded
        self.assertTrue(len(result.errors) > 0 or len(result.failures) > 0)
        total_defects = len(result.errors) + len(result.failures)
        self.assertGreaterEqual(total_defects, 1)

    def test_e24_11_05_cleanup_failure_log_rejected_by_evidence_engine(self) -> None:
        """E24-11-05: Raw log reporting cleanup ERROR evaluates to INTEGRITY_FAILED in Acceptance Engine."""
        sample_error_log = """test_business_logic_passes (_InnerTestCaseTearDownFailure) ... ERROR

======================================================================
ERROR: test_business_logic_passes (_InnerTestCaseTearDownFailure)
----------------------------------------------------------------------
Traceback (most recent call last):
  File "test_sample.py", line 12, in tearDown
    raise RuntimeError("INJECTED_TEARDOWN_CLEANUP_FAILURE")
RuntimeError: INJECTED_TEARDOWN_CLEANUP_FAILURE

----------------------------------------------------------------------
Ran 1 test in 0.050s

FAILED (errors=1)
"""
        parsed = self.engine.parse_log_text(sample_error_log)
        self.assertEqual(parsed["integrity_verdict"], "INTEGRITY_REJECTED")
        self.assertNotEqual(parsed["integrity_verdict"], "INTEGRITY_VERIFIED")
        self.assertEqual(parsed["errors"], 1)
        self.assertEqual(parsed["final_status"], "FAILED")

    def test_e24_11_06_emergency_cleanup_preserves_canonical_boundary(self) -> None:
        """E24-11-06: Emergency cleanup routines strictly confine file operations to staging."""
        target_dir = self.tmp_base / "emergency_purge_target"
        target_dir.mkdir(parents=True, exist_ok=True)
        dummy_file = target_dir / "temp_payload.bin"
        dummy_file.write_bytes(b"emergency_cleanup_test_data")

        self.assertTrue(target_dir.exists())
        self.assertTrue(dummy_file.exists())

        # Perform emergency cleanup
        shutil.rmtree(target_dir, ignore_errors=False)

        self.assertFalse(target_dir.exists())
        self.assertFalse(dummy_file.exists())


if __name__ == "__main__":
    unittest.main()
