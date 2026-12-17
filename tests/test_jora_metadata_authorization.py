#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test Suite: Jora Owner Attestation Closure & Real Metadata Inventory (TZ-0065).

Verifies Edge Cases E65-01 through E65-16 under PGSM v1.0.0 and Project Invariants.
Governed by PROF-TZ-0065.md, ADR-0017, ADR-0018, ADR-0023, ADR-0024.
Strict offline, fail-closed boundaries: 0 network calls, 0 private directory I/O.
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import unittest
from typing import Any, Dict

# Ensure project root is in sys.path
PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tests.fixture_lifecycle import safe_clean_child_fixture
from project_state.tools.preflight_local_dialogue_candidate import (
    JoraMetadataAuthorizationGate,
    PreflightError,
    verify_path_confinement,
)


class TestJoraMetadataAuthorization(unittest.TestCase):
    """Dedicated test suite covering edge cases E65-01 through E65-16 for Task TZ-0065."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = PROJECT_ROOT
        cls.staging_base = cls.project_root / "outputs/staging/test_jora_metadata_auth"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.fixtures_dir = cls.project_root / "tests/fixtures/tz0065"

    def setUp(self) -> None:
        self.test_run_dir = self.staging_base / f"case_{self._testMethodName}_{os.getpid()}"
        self.test_run_dir.mkdir(parents=True, exist_ok=True)
        self.gate = JoraMetadataAuthorizationGate(self.project_root)

    def tearDown(self) -> None:
        if self.test_run_dir.exists():
            safe_clean_child_fixture(self.test_run_dir, self.staging_base, self.project_root)

    def _load_fixture(self, filename: str) -> Dict[str, Any]:
        """Load fixture JSON from tests/fixtures/tz0065/."""
        fixture_path = self.fixtures_dir / filename
        with open(fixture_path, "r", encoding="utf-8") as f:
            return json.load(f)

    # -------------------------------------------------------------------------
    # E65-01: Valid metadata authorization -> PASS
    # -------------------------------------------------------------------------
    def test_e65_01_valid_metadata_authorization_pass(self) -> None:
        """E65-01: Valid owner attestation record authorizes metadata-only inspection."""
        data = self._load_fixture("valid_metadata_attestation.json")
        result = self.gate.evaluate_attestation_record("jora", data, current_time_iso="2026-11-19T01:00:00Z")
        self.assertEqual(result, "PASS")

    # -------------------------------------------------------------------------
    # E65-02: Missing owner attestation -> DENY
    # -------------------------------------------------------------------------
    def test_e65_02_missing_owner_attestation_deny(self) -> None:
        """E65-02: Absent owner attestation or missing CONFIRMED status results in DENY."""
        result_none = self.gate.evaluate_attestation_record("jora", None)
        self.assertEqual(result_none, "DENY")

        data_missing = self._load_fixture("missing_confirmation_attestation.json")
        result_missing = self.gate.evaluate_attestation_record("jora", data_missing)
        self.assertEqual(result_missing, "DENY")

    # -------------------------------------------------------------------------
    # E65-03: Expired authorization -> DENY
    # -------------------------------------------------------------------------
    def test_e65_03_expired_authorization_deny(self) -> None:
        """E65-03: Attestation record past valid_until_utc results in DENY."""
        data_expired = self._load_fixture("expired_metadata_attestation.json")
        result = self.gate.evaluate_attestation_record("jora", data_expired, current_time_iso="2026-11-19T01:00:00Z")
        self.assertEqual(result, "DENY")

    # -------------------------------------------------------------------------
    # E65-04: Wrong candidate ID -> DENY
    # -------------------------------------------------------------------------
    def test_e65_04_wrong_candidate_id_deny(self) -> None:
        """E65-04: Candidate other than registered target 'jora' results in DENY."""
        data_wrong = self._load_fixture("wrong_candidate_attestation.json")
        result_wrong_payload = self.gate.evaluate_attestation_record("jora", data_wrong)
        self.assertEqual(result_wrong_payload, "DENY")

        data_valid = self._load_fixture("valid_metadata_attestation.json")
        result_wrong_param = self.gate.evaluate_attestation_record("foreign_candidate", data_valid)
        self.assertEqual(result_wrong_param, "DENY")

    # -------------------------------------------------------------------------
    # E65-05: Content permission submitted for metadata gate -> NO_SCOPE_ESCALATION
    # -------------------------------------------------------------------------
    def test_e65_05_content_permission_submitted_no_scope_escalation(self) -> None:
        """E65-05: Submitting CONTENT permission to metadata gate returns NO_SCOPE_ESCALATION."""
        data_escalation = self._load_fixture("scope_escalation_attestation.json")
        result = self.gate.evaluate_attestation_record("jora", data_escalation, current_time_iso="2026-11-19T01:00:00Z")
        self.assertEqual(result, "NO_SCOPE_ESCALATION")

    # -------------------------------------------------------------------------
    # E65-06: Path traversal -> DENY_BEFORE_IO
    # -------------------------------------------------------------------------
    def test_e65_06_path_traversal_deny_before_io(self) -> None:
        """E65-06: Path traversal sequences (..) in candidate path are rejected before I/O."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_candidate_path("jora", "tg_saves/jora/../../secret")
        self.assertEqual(ctx.exception.code, "DENY_BEFORE_IO")

    # -------------------------------------------------------------------------
    # E65-07: Sibling path -> DENY_BEFORE_IO
    # -------------------------------------------------------------------------
    def test_e65_07_sibling_path_deny_before_io(self) -> None:
        """E65-07: Accessing sibling directory (tg_saves/lena) is rejected before I/O."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_candidate_path("jora", "tg_saves/lena/messages.html")
        self.assertEqual(ctx.exception.code, "DENY_BEFORE_IO")

    # -------------------------------------------------------------------------
    # E65-08: NTFS junction escape -> DENY
    # -------------------------------------------------------------------------
    def test_e65_08_ntfs_junction_escape_deny(self) -> None:
        """E65-08: System directory or external reparse point escape is rejected."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_candidate_path("jora", "C:/Windows/System32/config/SAM")
        self.assertEqual(ctx.exception.code, "DENY")

    # -------------------------------------------------------------------------
    # E65-09: Symlink outside candidate -> SKIP_NO_FOLLOW
    # -------------------------------------------------------------------------
    def test_e65_09_symlink_outside_candidate_skip_no_follow(self) -> None:
        """E65-09: Symlink pointing outside candidate boundary is skipped without traversal."""
        status_escape = self.gate.check_symlink_traversal(is_symlink=True, target_is_inside=False)
        self.assertEqual(status_escape, "SKIP_NO_FOLLOW")

        status_internal = self.gate.check_symlink_traversal(is_symlink=True, target_is_inside=True)
        self.assertEqual(status_internal, "FOLLOW_ALLOWED")

    # -------------------------------------------------------------------------
    # E65-10: Filename contains private identifier -> REDACT_FROM_TRACKED_OUTPUT
    # -------------------------------------------------------------------------
    def test_e65_10_filename_contains_private_identifier_redact(self) -> None:
        """E65-10: Filenames with sensitive personal identifiers are redacted from tracked output."""
        entry = self._load_fixture("synthetic_metadata_inventory_entry.json")
        sanitized = self.gate.sanitize_tracked_metadata_entry(entry)
        self.assertEqual(sanitized["redaction_status"], "REDACT_FROM_TRACKED_OUTPUT")
        self.assertEqual(sanitized["raw_filename"], "[REDACTED_FROM_TRACKED_OUTPUT]")

    # -------------------------------------------------------------------------
    # E65-11: File metadata read denied by OS -> RECORD_ERROR
    # -------------------------------------------------------------------------
    def test_e65_11_file_metadata_read_denied_by_os_record_error(self) -> None:
        """E65-11: Operating system PermissionError during metadata inspection records error."""
        os_error = PermissionError("Access is denied")
        status = self.gate.handle_metadata_read_error(os_error)
        self.assertEqual(status, "RECORD_ERROR")

    # -------------------------------------------------------------------------
    # E65-12: Authorization revoked during inventory -> STOP
    # -------------------------------------------------------------------------
    def test_e65_12_authorization_revoked_during_inventory_stop(self) -> None:
        """E65-12: Revocation of attestation mid-inventory immediately halts execution."""
        status_revoked = self.gate.check_revocation_during_inventory(is_revoked=True)
        self.assertEqual(status_revoked, "STOP")

        status_active = self.gate.check_revocation_during_inventory(is_revoked=False)
        self.assertEqual(status_active, "CONTINUE")

    # -------------------------------------------------------------------------
    # E65-13: Missing Pillow in one interpreter -> ENVIRONMENT_SPECIFIC
    # -------------------------------------------------------------------------
    def test_e65_13_missing_pillow_in_one_interpreter_environment_specific(self) -> None:
        """E65-13: Pillow available in one environment but missing in another returns ENVIRONMENT_SPECIFIC."""
        census = self._load_fixture("synthetic_interpreter_census.json")
        status = self.gate.reconcile_pillow_environments(census["interpreters_different_availability"])
        self.assertEqual(status, "ENVIRONMENT_SPECIFIC")

    # -------------------------------------------------------------------------
    # E65-14: Different Pillow versions -> REPORT_VARIANCE
    # -------------------------------------------------------------------------
    def test_e65_14_different_pillow_versions_report_variance(self) -> None:
        """E65-14: Variance in Pillow versions across environments returns REPORT_VARIANCE."""
        census = self._load_fixture("synthetic_interpreter_census.json")
        status = self.gate.reconcile_pillow_environments(census["interpreters_version_variance"])
        self.assertEqual(status, "REPORT_VARIANCE")

    # -------------------------------------------------------------------------
    # E65-15: Real source content read attempted -> REJECT
    # -------------------------------------------------------------------------
    def test_e65_15_real_source_content_read_attempted_reject(self) -> None:
        """E65-15: Attempt to execute message or media content operations is strictly rejected."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_content_read_attempt("read_messages")
        self.assertEqual(ctx.exception.code, "REJECT")

        with self.assertRaises(PreflightError) as ctx_media:
            self.gate.validate_content_read_attempt("decode_audio")
        self.assertEqual(ctx_media.exception.code, "REJECT")

    # -------------------------------------------------------------------------
    # E65-16: Private attestation staged in Git -> REJECT
    # -------------------------------------------------------------------------
    def test_e65_16_private_attestation_staged_in_git_reject(self) -> None:
        """E65-16: Attempting to stage private attestation document to Git is rejected."""
        with self.assertRaises(PreflightError) as ctx:
            self.gate.validate_git_attestation_containment("outputs/staging/tz0065/owner_metadata_attestation.json", is_staged=True)
        self.assertEqual(ctx.exception.code, "REJECT")

        status_ok = self.gate.validate_git_attestation_containment("project_state/tasks/TZ-0065/METADATA_AUTHORIZATION_RESULT.json", is_staged=True)
        self.assertEqual(status_ok, "CONTAINMENT_OK")


if __name__ == "__main__":
    unittest.main()
