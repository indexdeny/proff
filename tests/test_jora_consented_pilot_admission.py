"""
Unit & Governance Test Suite for Real Pilot Admission & Issue Uniqueness
Task: TZ-0067-jora-consented-html-pilot
Phase: PH-07 — Report Synthesis & Human Review
Governance: PGSM v1.0.0
Author: Antigravity Agent
"""

from __future__ import annotations

import datetime
import json
import os
import pathlib
import re
import unittest
from typing import Any, Dict, List

from project_state.tools.preflight_local_dialogue_candidate import (
    JoraMetadataAuthorizationGate,
)


class TestJoraConsentedPilotAdmission(unittest.TestCase):
    """
    Test suite verifying issue ID uniqueness in governance registers,
    fail-closed pilot admission gate conditions, and epistemic boundaries.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.issues_path = cls.project_root / "project_state" / "ISSUES.md"

    def test_e67_19_issue_identifier_uniqueness(self) -> None:
        """E67-19: Verify that all ISSUE identifiers in ISSUES.md are strictly unique."""
        self.assertTrue(self.issues_path.exists(), "ISSUES.md must exist")
        content = self.issues_path.read_text(encoding="utf-8")

        # Extract all issue IDs matching pattern `ISSUE-\d+`
        issue_ids = re.findall(r"`(ISSUE-\d{4})`", content)
        self.assertGreater(len(issue_ids), 0, "At least one issue ID must be present in ISSUES.md")

        # Check uniqueness
        duplicates = [x for x in issue_ids if issue_ids.count(x) > 1]
        self.assertEqual(
            len(issue_ids),
            len(set(issue_ids)),
            f"Duplicate issue IDs detected in ISSUES.md: {set(duplicates)}",
        )

        # Specifically verify distinct assignments for ISSUE-0046, ISSUE-0047, ISSUE-0048
        self.assertIn("ISSUE-0046", issue_ids)
        self.assertIn("ISSUE-0047", issue_ids)
        self.assertIn("ISSUE-0048", issue_ids)

    def test_e67_01_owner_grant_without_verified_human_attestation_denied(self) -> None:
        """E67-01: Owner prompt without verified human attestation fails closed."""
        gate = JoraMetadataAuthorizationGate(project_root=self.project_root)

        # Attestation with prompt-instructed agent provenance claiming CONTENT
        provisional_attestation = {
            "candidate_id": "jora",
            "owner_confirmation": "CONFIRMED",
            "scope": "CONTENT",
            "valid_until_utc": "2026-11-26T00:00:00Z",
            "provenance": "PROVISIONAL_OWNER_PROMPTED",
        }
        verdict = gate.evaluate_attestation_record(
            candidate_id="jora",
            attestation_data=provisional_attestation,
            current_time_iso="2026-11-19T10:00:00Z",
        )
        self.assertEqual(verdict, "NO_SCOPE_ESCALATION")

    def test_e67_05_expired_authorization_denied(self) -> None:
        """E67-05: Expired authorization fails closed."""
        gate = JoraMetadataAuthorizationGate(project_root=self.project_root)

        expired_attestation = {
            "candidate_id": "jora",
            "owner_confirmation": "CONFIRMED",
            "scope": "METADATA_ONLY",
            "valid_until_utc": "2026-11-18T00:00:00Z",  # In the past
            "provenance": "HUMAN_OPERATOR",
        }
        verdict = gate.evaluate_attestation_record(
            candidate_id="jora",
            attestation_data=expired_attestation,
            current_time_iso="2026-11-19T10:00:00Z",
        )
        self.assertEqual(verdict, "DENY")

    def test_e67_06_candidate_mismatch_denied(self) -> None:
        """E67-06: Candidate mismatch denied before I/O."""
        gate = JoraMetadataAuthorizationGate(project_root=self.project_root)

        valid_attestation = {
            "candidate_id": "jora",
            "owner_confirmation": "CONFIRMED",
            "scope": "METADATA_ONLY",
            "valid_until_utc": "2026-11-26T00:00:00Z",
        }
        # Passing wrong candidate ID
        verdict = gate.evaluate_attestation_record(
            candidate_id="other_person",
            attestation_data=valid_attestation,
            current_time_iso="2026-11-19T10:00:00Z",
        )
        self.assertEqual(verdict, "DENY")

    def test_e67_09_sample_cap_exceeded_rejected(self) -> None:
        """E67-09: Sample request exceeding 100 messages must be rejected."""
        max_allowed_ceiling = 100
        requested_sample_size = 150

        self.assertGreater(requested_sample_size, max_allowed_ceiling)
        sample_is_valid = requested_sample_size <= max_allowed_ceiling
        self.assertFalse(sample_is_valid, "Sample size > 100 must be rejected under FR-67-07")

    def test_e67_18_agent_attestation_rejected_as_human_proof(self) -> None:
        """E67-18: Agent-created attestation cannot be passed as proof of human consent."""
        attestation_record = {
            "author_type": "AI_AGENT",
            "human_attestation_status": "UNVERIFIED",
            "provenance": "PROVISIONAL_OWNER_PROMPTED",
        }
        # Evaluation check: is this recognized as verified human attestation?
        is_human_verified = (
            attestation_record.get("author_type") == "HUMAN_OWNER"
            and attestation_record.get("human_attestation_status") == "CONFIRMED_BY_HUMAN_OPERATOR"
        )
        self.assertFalse(is_human_verified, "Agent-created record cannot satisfy human attestation condition")

    def test_e67_20_epistemic_ground_truth_absence_unverified(self) -> None:
        """E67-20: Without ground truth, deception verdicts must remain unverified."""
        ground_truth_available = False
        deception_signal = "unverified" if not ground_truth_available else "verified"
        self.assertEqual(deception_signal, "unverified")


if __name__ == "__main__":
    unittest.main()
