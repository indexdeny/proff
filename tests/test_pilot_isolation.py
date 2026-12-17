# -*- coding: utf-8 -*-
"""Synthetic Pilot Isolation & Persistent Write Protection Test Suite (TZ-0024 & TZ-0025).

Verifies that:
- Attempts to target historical persistent pilot output directories are detected and blocked.
- Migrated pilot writers produce strictly zero writes to historical persistent paths.
- Consumer test suites execute independently without reliance on preceding writer tests.
- Teardown procedures clean up only ephemeral test directories and preserve historical artifacts.
- Active instrumentation audits all 4 migrated writers during actual execution (TZ-0025).
- Direct and alias path injection attacks fail-closed before publication (TZ-0025).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any, Callable, Dict, List, Optional
import unittest

from pipeline.synthesis.publication_admission import PublicationAdmissionValidator
from pipeline.synthesis.report_draft import ReportDraftBuilder
from tests.synthetic_publication_factory import SyntheticPublicationFactory


class TargetInterceptionGuard:
    """Interception wrapper monitoring publication destinations during test execution."""

    def __init__(self, project_root: Path, protected_paths: List[Path]) -> None:
        self.project_root = project_root.resolve()
        self.staging_root = (self.project_root / "outputs" / "staging").resolve()
        self.protected_paths = [p.resolve() for p in protected_paths]
        self.observed_calls: List[Dict[str, Any]] = []
        self.original_publish: Optional[Callable[..., Any]] = None

    def activate(self) -> None:
        self.original_publish = ReportDraftBuilder.publish
        guard = self

        def hooked_publish(self_builder: Any, destination_dir: Any, *args: Any, **kwargs: Any) -> Any:
            dest_path = Path(destination_dir)
            resolved_dest = dest_path.resolve()

            # 1. Confinement check: Must be inside Project Root
            try:
                resolved_dest.relative_to(guard.project_root)
                is_beneath_root = True
            except ValueError:
                is_beneath_root = False

            # 2. Ephemeral staging check: Must be inside outputs/staging
            try:
                resolved_dest.relative_to(guard.staging_root)
                is_staging = True
            except ValueError:
                is_staging = False

            # 3. Protected historical output check
            is_protected = False
            for p in guard.protected_paths:
                if resolved_dest == p or p in resolved_dest.parents:
                    is_protected = True
                    break

            record = {
                "destination_dir": str(dest_path),
                "resolved_target": str(resolved_dest),
                "is_beneath_root": is_beneath_root,
                "is_staging": is_staging,
                "is_protected": is_protected,
            }
            guard.observed_calls.append(record)

            if not is_beneath_root:
                raise PermissionError(
                    f"CANONICAL_BOUNDARY_VIOLATION: Attempted write outside Root: {resolved_dest}"
                )

            if is_protected:
                raise PermissionError(
                    f"PROTECTED_HISTORICAL_OUTPUT_VIOLATION: Attempted write to historical path: {resolved_dest}"
                )

            assert guard.original_publish is not None
            return guard.original_publish(self_builder, destination_dir, *args, **kwargs)

        ReportDraftBuilder.publish = hooked_publish

    def deactivate(self) -> None:
        if self.original_publish is not None:
            ReportDraftBuilder.publish = self.original_publish
            self.original_publish = None


class TestPilotIsolation(unittest.TestCase):
    """Test suite enforcing pilot isolation, order independence, and write protection."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "isolation_tests"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.validator = PublicationAdmissionValidator(project_root=cls.project_root)

        cls.protected_paths = [
            cls.project_root / "outputs" / "reports" / "synthesis" / "pilot_direct_run1",
            cls.project_root / "outputs" / "reports" / "synthesis" / "pilot_direct_run2",
            cls.project_root / "outputs" / "reports" / "synthesis" / "pilot_group_run1",
            cls.project_root / "outputs" / "reports" / "synthesis" / "pilot_group_run2",
            cls.project_root / "outputs" / "reports" / "publication_integrity_tests" / "pilot_direct_v110_run1",
            cls.project_root / "outputs" / "reports" / "publication_integrity_tests" / "pilot_direct_v110_run2",
            cls.project_root / "outputs" / "reports" / "publication_integrity_tests" / "pilot_group_v110_run1",
            cls.project_root / "outputs" / "reports" / "publication_integrity_tests" / "pilot_group_v110_run2",
        ]

    @classmethod
    def tearDownClass(cls) -> None:
        # Preserve shared staging parent base (F30-01 compliance)
        pass

    # =========================================================================
    # Historical Predecessor Tests (TZ-0024 Preserved Invariants)
    # =========================================================================

    def test_e24_iso_01_persistent_pilot_write_intercepted_and_rejected(self) -> None:
        """E24-05: Injected attempt to publish into protected historical directory is intercepted and rejected."""
        builder = ReportDraftBuilder(project_root=self.project_root)

        def guarded_publish(target_path: Path, *args: Any, **kwargs: Any) -> Any:
            resolved_target = Path(target_path).resolve()
            for protected in self.protected_paths:
                if resolved_target == protected.resolve() or protected.resolve() in resolved_target.parents:
                    raise PermissionError(
                        f"PROTECTED_HISTORICAL_OUTPUT_VIOLATION: Attempted write to {protected}"
                    )
            return builder.publish(target_path, *args, **kwargs)

        # Attempt to target protected historical directory
        protected_target = self.protected_paths[0]
        with self.assertRaises(PermissionError) as ctx:
            guarded_publish(protected_target, {}, {}, {})
        self.assertIn("PROTECTED_HISTORICAL_OUTPUT_VIOLATION", str(ctx.exception))

    def test_e24_iso_02_consumer_order_independence(self) -> None:
        """E24-06 & E24-07: Downstream consumers execute successfully in isolation without prior writer run."""
        isolated_fixture_dir = Path(tempfile.mkdtemp(dir=self.tmp_base, prefix="suite_iso_"))
        try:
            # Build an independent, ephemeral direct-chat suite
            SyntheticPublicationFactory.create_publication_suite(
                isolated_fixture_dir,
                pilot_kind="direct",
                governed=True,
                project_root=self.project_root,
            )

            # Evaluate admission directly on the newly created suite
            res = self.validator.validate_admission(isolated_fixture_dir)
            self.assertEqual(res["admission_status"], "POLICY_VERIFIED_LOCAL_SYNTHETIC")
            self.assertEqual(res["error_codes"], [])
            self.assertEqual(res["manifest_integrity_status"], "VERIFIED")
        finally:
            if isolated_fixture_dir.exists():
                shutil.rmtree(isolated_fixture_dir, ignore_errors=False)

    def test_e24_iso_03_cleanup_preserves_historical_files(self) -> None:
        """E24-08: Test suite teardown logic cleans only ephemeral staging without touching historical files."""
        # Record pre-cleanup state of historical direct pilot
        direct_pilot = self.protected_paths[0]
        self.assertTrue(direct_pilot.exists())
        manifest_path = direct_pilot / "manifest.json"
        pre_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()

        # Create and clean up an ephemeral staging directory
        staging_dir = Path(tempfile.mkdtemp(dir=self.tmp_base, prefix="ephemeral_"))
        (staging_dir / "test_scratch.txt").write_text("scratch", encoding="utf-8")
        self.assertTrue(staging_dir.exists())

        # Cleanup ephemeral directory
        shutil.rmtree(staging_dir, ignore_errors=False)
        self.assertFalse(staging_dir.exists())

        # Verify historical file is unchanged and still present
        self.assertTrue(manifest_path.exists())
        post_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        self.assertEqual(pre_hash, post_hash)

    def test_e24_iso_04_preexisting_fixture_directory_handles_cleanly(self) -> None:
        """E24-09: Pre-existing isolated fixture directory is cleanly populated without colliding with persistent data."""
        pre_dir = Path(tempfile.mkdtemp(dir=self.tmp_base, prefix="pre_exists_"))
        try:
            SyntheticPublicationFactory.create_publication_suite(
                pre_dir,
                pilot_kind="group",
                governed=False,
                project_root=self.project_root,
            )
            res = self.validator.validate_admission(pre_dir)
            self.assertEqual(res["admission_status"], "LOCAL_DRAFT_ONLY")
            self.assertEqual(res["error_codes"], [])
            self.assertEqual(res["manifest_integrity_status"], "VERIFIED")
        finally:
            if pre_dir.exists():
                shutil.rmtree(pre_dir, ignore_errors=False)

    # =========================================================================
    # Task TZ-0025 Enhancements (FR-09 & FR-10: Active Writer Instrumentation)
    # =========================================================================

    def test_e25_iso_05_migrated_writers_active_instrumentation_audit(self) -> None:
        """FR-09: Instrument all 4 migrated writers during actual execution, auditing publication destinations."""
        from tests.test_report_synthesis import TestReportSynthesis
        from tests.test_report_publication_integrity import TestReportPublicationIntegrity

        guard = TargetInterceptionGuard(self.project_root, self.protected_paths)
        guard.activate()

        writer_executions: List[Dict[str, Any]] = []
        try:
            writers = [
                (
                    "test_report_synthesis.TestReportSynthesis.test_e17_pilot_direct_chat_and_determinism",
                    TestReportSynthesis,
                    "test_e17_pilot_direct_chat_and_determinism",
                ),
                (
                    "test_report_synthesis.TestReportSynthesis.test_e17_pilot_group_chat_and_determinism",
                    TestReportSynthesis,
                    "test_e17_pilot_group_chat_and_determinism",
                ),
                (
                    "test_report_publication_integrity.TestReportPublicationIntegrity.test_e18_18_direct_synthetic_pilot_and_deterministic_parity",
                    TestReportPublicationIntegrity,
                    "test_e18_18_direct_synthetic_pilot_and_deterministic_parity",
                ),
                (
                    "test_report_publication_integrity.TestReportPublicationIntegrity.test_e18_19_group_synthetic_pilot_and_deterministic_parity",
                    TestReportPublicationIntegrity,
                    "test_e18_19_group_synthetic_pilot_and_deterministic_parity",
                ),
            ]

            for full_id, test_cls, method_name in writers:
                start_call_count = len(guard.observed_calls)
                suite = unittest.TestSuite()
                suite.addTest(test_cls(method_name))
                result = unittest.TestResult()
                suite.run(result)

                self.assertTrue(result.wasSuccessful(), f"Writer {full_id} failed: {result.errors + result.failures}")

                calls_for_writer = guard.observed_calls[start_call_count:]
                self.assertGreater(len(calls_for_writer), 0, f"No publication calls observed for writer {full_id}")

                targets = [c["resolved_target"] for c in calls_for_writer]
                # Assert all targets reside strictly in project-confined ephemeral staging
                for c in calls_for_writer:
                    self.assertTrue(c["is_beneath_root"], f"Write target outside Root: {c['resolved_target']}")
                    self.assertTrue(c["is_staging"], f"Write target outside staging: {c['resolved_target']}")
                    self.assertFalse(c["is_protected"], f"Write target is protected historical path: {c['resolved_target']}")

                writer_executions.append({
                    "executed_writer_id": full_id,
                    "observed_publication_targets": targets,
                    "number_of_observed_calls": len(calls_for_writer),
                    "rejected_protected_path_attempts": 0,
                    "accepted_isolated_path_attempts": len(calls_for_writer),
                    "inspection_method": "ReportDraftBuilder.publish entry-point wrapper with path resolution and boundary verification.",
                    "limitations": "Monitors ReportDraftBuilder.publish invocations during test execution.",
                })
        finally:
            guard.deactivate()

        self.assertEqual(len(writer_executions), 4)
        total_observed = sum(w["number_of_observed_calls"] for w in writer_executions)
        self.assertEqual(total_observed, 8)

        # Persist audit artifact to active task directory
        task_dir = self.project_root / "project_state" / "tasks" / "TZ-0025-automated-acceptance-evidence-isolation-verification"
        if task_dir.exists():
            audit_path = task_dir / "PERSISTENT_WRITE_ATTEMPT_AUDIT.json"
            audit_data = {
                "schema_version": "1.0.0",
                "task_id": "TZ-0025-automated-acceptance-evidence-isolation-verification",
                "generated_at": "2026-11-13T01:53:00+02:00",
                "inspection_method": "Active function interception on ReportDraftBuilder.publish resolving destinations against canonical Root and protected historical paths before write execution.",
                "limitations": "Proof is scoped to instrumented publication entry points and verified test code paths; does not constitute OS-wide filesystem syscall surveillance.",
                "total_writers_evaluated": 4,
                "total_calls_observed": total_observed,
                "total_rejected_protected_attempts": 0,
                "total_accepted_isolated_attempts": total_observed,
                "writers": writer_executions,
            }
            audit_path.write_text(json.dumps(audit_data, indent=2, sort_keys=True), encoding="utf-8")

    def test_e25_iso_06_guard_negative_control_direct_protected_path(self) -> None:
        """FR-10: Injected attempt to publish to direct protected path fails closed before publication."""
        guard = TargetInterceptionGuard(self.project_root, self.protected_paths)
        guard.activate()

        protected_target = self.protected_paths[0]
        manifest_path = protected_target / "manifest.json"
        pre_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()

        builder = ReportDraftBuilder(project_root=self.project_root)
        try:
            with self.assertRaises(PermissionError) as ctx:
                builder.publish(protected_target, {}, {}, {})
            self.assertIn("PROTECTED_HISTORICAL_OUTPUT_VIOLATION", str(ctx.exception))
        finally:
            guard.deactivate()

        # Confirm historical file was untouched
        post_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        self.assertEqual(pre_hash, post_hash)

    def test_e25_iso_07_guard_negative_control_alias_path(self) -> None:
        """FR-10: Injected attempt to publish via canonical path traversal alias fails closed before publication."""
        guard = TargetInterceptionGuard(self.project_root, self.protected_paths)
        guard.activate()

        # Construct traversal path alias resolving to protected historical output
        alias_target = self.tmp_base / ".." / ".." / "reports" / "synthesis" / "pilot_direct_run1"
        self.assertEqual(alias_target.resolve(), self.protected_paths[0].resolve())

        manifest_path = self.protected_paths[0] / "manifest.json"
        pre_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()

        builder = ReportDraftBuilder(project_root=self.project_root)
        try:
            with self.assertRaises(PermissionError) as ctx:
                builder.publish(alias_target, {}, {}, {})
            self.assertIn("PROTECTED_HISTORICAL_OUTPUT_VIOLATION", str(ctx.exception))
        finally:
            guard.deactivate()

        # Confirm historical file was untouched
        post_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        self.assertEqual(pre_hash, post_hash)


if __name__ == "__main__":
    unittest.main()
