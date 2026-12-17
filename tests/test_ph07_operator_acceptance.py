# -*- coding: utf-8 -*-
"""Dedicated Test Suite for TZ-0060: PH-07 Operator Acceptance & Evidence Gate.

Covers edge cases E60-01 through E60-24 pursuant to PROF-TZ-0060.md.
Follows Wave 4C fixture lifecycle standards with zero unconfined tempfile calls.
All scenarios enforce fail-closed verification, privacy boundary confinement,
evidence referential integrity, quote preservation (RU/UA), non-diagnostic bounds,
and research-only scientific gates (production_methods_activated = 0).
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from typing import Any, Dict, List, Set

from tests.fixture_lifecycle import safe_clean_child_fixture
from project_state.tools.synthetic_human_review_workbench import (
    SyntheticHumanReviewWorkbench,
    WorkbenchError,
    sanitize_markdown_quote,
)
from project_state.tools.validate_ph07_exit_evidence import (
    PH07ExitValidator,
    PH07ValidationError,
)


class TestPH07OperatorAcceptance(unittest.TestCase):
    """Dedicated test suite for TZ-0060 Edge Cases E60-01 .. E60-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_run_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_tz0060_acceptance").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_run_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="test_acc_", dir=str(self.tmp_base))
        ).resolve()
        self.owned_fixtures.add(self.test_run_dir)
        self.workbench = SyntheticHumanReviewWorkbench(self.project_root, strict=True, allow_test_mode=True)

    def tearDown(self) -> None:
        for path in list(self.owned_fixtures):
            safe_clean_child_fixture(path, self.tmp_base)
        self.owned_fixtures.clear()

    # -------------------------------------------------------------------------
    # Scenario report paths
    # -------------------------------------------------------------------------
    def _get_scenario_a_path(self) -> pathlib.Path:
        return self.project_root / "outputs" / "staging" / "tz0054" / "scenario_a" / "reviewed_report.json"

    def _get_scenario_b_path(self) -> pathlib.Path:
        return self.project_root / "outputs" / "staging" / "tz0054" / "scenario_b" / "reviewed_report.json"

    # -------------------------------------------------------------------------
    # E60-01: Valid Scenario A prepare -> PASS
    # -------------------------------------------------------------------------
    def test_e60_01_valid_scenario_a_prepare(self) -> None:
        """E60-01: Valid Scenario A prepare produces complete review packet and manifest."""
        out_dir = self.test_run_dir / "packet_scen_a"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e60_01_test",
        )
        self.assertEqual(res["session_id"], "ses_e60_01_test")
        self.assertTrue(res["packet_json"].is_file())
        self.assertTrue(res["packet_md"].is_file())
        self.assertTrue(res["manifest_json"].is_file())
        self.assertEqual(res["total_items"], 1)
        self.assertEqual(res["pending_items"], 0)

    # -------------------------------------------------------------------------
    # E60-02: Valid Scenario A validate -> PASS
    # -------------------------------------------------------------------------
    def test_e60_02_valid_scenario_a_validate(self) -> None:
        """E60-02: Valid Scenario A review packet passes evidentiary and structural validation."""
        out_dir = self.test_run_dir / "packet_scen_a_val"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )
        val_res = self.workbench.validate_packet(res["packet_json"])
        self.assertEqual(val_res["status"], "VALID")
        self.assertEqual(val_res["total_items"], 1)
        self.assertEqual(val_res["observations_count"], 12)
        self.assertEqual(val_res["evidence_anchors_count"], 6)

    # -------------------------------------------------------------------------
    # E60-03: Valid Scenario A record -> PASS
    # -------------------------------------------------------------------------
    def test_e60_03_valid_scenario_a_record(self) -> None:
        """E60-03: Valid Scenario A manual decision request is recorded cleanly and atomically."""
        out_dir = self.test_run_dir / "packet_scen_a_rec"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e60_03_test",
        )
        dec_fixture = self.project_root / "tests" / "fixtures" / "tz0060" / "synthetic_scenario_a_decision_request.json"
        dec_data = json.loads(dec_fixture.read_text(encoding="utf-8"))
        dec_data["review_session_id"] = "ses_e60_03_test"

        tmp_dec = self.test_run_dir / "my_decisions_a.json"
        tmp_dec.write_text(json.dumps(dec_data, indent=2), encoding="utf-8")
        out_rec = out_dir / "RECORDED_DECISIONS.json"

        rec_res = self.workbench.record_decisions(
            packet_path=res["packet_json"],
            decisions_path=tmp_dec,
            output_path=out_rec,
        )
        self.assertEqual(rec_res["status"], "RECORDED")
        self.assertEqual(rec_res["total_items"], 1)
        self.assertEqual(rec_res["decided_items"], 1)
        self.assertEqual(rec_res["pending_items"], 0)
        self.assertTrue(out_rec.is_file())

    # -------------------------------------------------------------------------
    # E60-04: Valid Scenario A status -> PASS
    # -------------------------------------------------------------------------
    def test_e60_04_valid_scenario_a_status(self) -> None:
        """E60-04: Valid Scenario A status reflects non-clinical bounds and unverified attestation."""
        out_dir = self.test_run_dir / "packet_scen_a_status"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )
        status_res = self.workbench.get_status(res["packet_json"])
        self.assertEqual(status_res["scientific_status"], "RESEARCH_ONLY")
        self.assertEqual(status_res["production_methods_activated"], 0)
        self.assertEqual(status_res["human_attestation_status"], "HUMAN_REVIEW_REQUIRED")
        self.assertEqual(status_res["ph07_exit_authorization"], "NOT_AUTHORIZED")
        self.assertEqual(status_res["recommended_disposition"], "RETAIN_PH07_IN_PROGRESS")

    # -------------------------------------------------------------------------
    # E60-05: Valid Scenario B prepare -> PASS
    # -------------------------------------------------------------------------
    def test_e60_05_valid_scenario_b_prepare(self) -> None:
        """E60-05: Valid Scenario B prepare extracts 3 total items (2 decided, 1 pending)."""
        out_dir = self.test_run_dir / "packet_scen_b"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_b_path(),
            output_dir=out_dir,
            session_id="ses_e60_05_test",
        )
        self.assertEqual(res["total_items"], 3)
        self.assertEqual(res["pending_items"], 1)
        self.assertTrue(res["packet_json"].is_file())

    # -------------------------------------------------------------------------
    # E60-06: Valid Scenario B validate -> PASS
    # -------------------------------------------------------------------------
    def test_e60_06_valid_scenario_b_validate(self) -> None:
        """E60-06: Valid Scenario B packet passes full validation with multi-item anchors."""
        out_dir = self.test_run_dir / "packet_scen_b_val"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_b_path(),
            output_dir=out_dir,
        )
        val_res = self.workbench.validate_packet(res["packet_json"])
        self.assertEqual(val_res["status"], "VALID")
        self.assertEqual(val_res["total_items"], 3)
        self.assertEqual(val_res["observations_count"], 1)
        self.assertEqual(val_res["evidence_anchors_count"], 3)

    # -------------------------------------------------------------------------
    # E60-07: Valid Scenario B record -> PASS
    # -------------------------------------------------------------------------
    def test_e60_07_valid_scenario_b_record(self) -> None:
        """E60-07: Recording decisions for Scenario B completes review queue cleanly."""
        out_dir = self.test_run_dir / "packet_scen_b_rec"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_b_path(),
            output_dir=out_dir,
            session_id="ses_e60_07_test",
        )
        dec_fixture = self.project_root / "tests" / "fixtures" / "tz0060" / "synthetic_scenario_b_decision_request.json"
        dec_data = json.loads(dec_fixture.read_text(encoding="utf-8"))
        dec_data["review_session_id"] = "ses_e60_07_test"

        tmp_dec = self.test_run_dir / "my_decisions_b.json"
        tmp_dec.write_text(json.dumps(dec_data, indent=2), encoding="utf-8")
        out_rec = out_dir / "RECORDED_DECISIONS.json"

        rec_res = self.workbench.record_decisions(
            packet_path=res["packet_json"],
            decisions_path=tmp_dec,
            output_path=out_rec,
        )
        self.assertEqual(rec_res["status"], "RECORDED")
        self.assertEqual(rec_res["total_items"], 3)
        self.assertEqual(rec_res["decided_items"], 3)
        self.assertEqual(rec_res["pending_items"], 0)

    # -------------------------------------------------------------------------
    # E60-08: Valid Scenario B status -> PASS
    # -------------------------------------------------------------------------
    def test_e60_08_valid_scenario_b_status(self) -> None:
        """E60-08: Scenario B status reports accurate item summary and exit gating."""
        out_dir = self.test_run_dir / "packet_scen_b_status"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_b_path(),
            output_dir=out_dir,
        )
        status_res = self.workbench.get_status(res["packet_json"])
        self.assertEqual(status_res["coverage_metrics"]["total_review_items"], 3)
        self.assertEqual(status_res["coverage_metrics"]["decided_items"], 2)
        self.assertEqual(status_res["coverage_metrics"]["pending_items"], 1)
        self.assertEqual(status_res["human_attestation_status"], "HUMAN_REVIEW_REQUIRED")
        self.assertEqual(status_res["ph07_exit_authorization"], "NOT_AUTHORIZED")

    # -------------------------------------------------------------------------
    # E60-09: Review item counts mismatch -> REJECT
    # -------------------------------------------------------------------------
    def test_e60_09_review_item_counts_mismatch_rejected(self) -> None:
        """E60-09: Conservation mismatch in review item counts raises REVIEW_QUEUE_CONSERVATION_ERROR."""
        out_dir = self.test_run_dir / "packet_scen_b_mismatch"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_b_path(),
            output_dir=out_dir,
            session_id="ses_e60_09_test",
        )
        # Mutate packet review items to inject conservation mismatch
        packet_data = json.loads(res["packet_json"].read_text(encoding="utf-8"))
        # Drop one item from review_items without adjusting coverage_metrics
        packet_data["review_items"].pop()
        res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        # Now attempting to record 3 decisions on a 2-item packet fails
        dec_fixture = self.project_root / "tests" / "fixtures" / "tz0060" / "synthetic_scenario_b_decision_request.json"
        dec_data = json.loads(dec_fixture.read_text(encoding="utf-8"))
        dec_data["review_session_id"] = "ses_e60_09_test"
        tmp_dec = self.test_run_dir / "mismatch_dec.json"
        tmp_dec.write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res["packet_json"],
                decisions_path=tmp_dec,
                output_path=out_dir / "FAIL.json",
            )
        self.assertIn(ctx.exception.code, ["UNKNOWN_REVIEW_ITEM", "REVIEW_QUEUE_CONSERVATION_ERROR"])

    # -------------------------------------------------------------------------
    # E60-10: Cross-run item ID -> REJECT
    # -------------------------------------------------------------------------
    def test_e60_10_cross_run_item_id_rejected(self) -> None:
        """E60-10: Submitting decision for foreign scenario item ID raises UNKNOWN_REVIEW_ITEM."""
        out_dir = self.test_run_dir / "packet_cross_run"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e60_10_test",
        )
        # Decision targets Scenario B item ID (ritem_1111...) inside Scenario A session
        dec_payload = {
            "contract_version": "1.0.0",
            "review_session_id": "ses_e60_10_test",
            "related_report_id": "rep_f378c2a52070a7c23e562d77c1955d4a",
            "reviewer_identity": {"reviewer_role": "LOCAL_HUMAN_OPERATOR"},
            "decisions": [
                {
                    "decision_id": "dec_cross_run_001",
                    "review_item_id": "ritem_11111111111111111111111111111111", # Foreign ID!
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW",
                    "reviewer_notes": "Attempting cross-run injection",
                }
            ],
        }
        tmp_dec = self.test_run_dir / "cross_dec.json"
        tmp_dec.write_text(json.dumps(dec_payload), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res["packet_json"],
                decisions_path=tmp_dec,
                output_path=out_dir / "FAIL.json",
            )
        self.assertEqual(ctx.exception.code, "UNKNOWN_REVIEW_ITEM")

    # -------------------------------------------------------------------------
    # E60-11: Evidence hash mismatch / dangling anchor -> REJECT
    # -------------------------------------------------------------------------
    def test_e60_11_evidence_hash_mismatch_or_dangling_rejected(self) -> None:
        """E60-11: Review item referencing nonexistent anchor raises DANGLING_EVIDENCE_REFERENCE."""
        out_dir = self.test_run_dir / "packet_dangling"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )
        packet_data = json.loads(res["packet_json"].read_text(encoding="utf-8"))
        packet_data["review_items"][0]["evidence_refs"].append("ev_fake_nonexistent_anchor_99999")
        res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(res["packet_json"])
        self.assertEqual(ctx.exception.code, "DANGLING_EVIDENCE_REFERENCE")

    # -------------------------------------------------------------------------
    # E60-12: Quote modification -> REJECT
    # -------------------------------------------------------------------------
    def test_e60_12_quote_modification_rejected(self) -> None:
        """E60-12: Alteration of quoted evidence excerpt raises EVIDENCE_QUOTE_MODIFIED."""
        out_dir = self.test_run_dir / "packet_altered_quote"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )
        packet_data = json.loads(res["packet_json"].read_text(encoding="utf-8"))
        # Alter quote codepoint
        packet_data["review_items"][0]["original_quotes"] = [
            "Добрый день! Напоминаю, что финальное совещание ПОЛНОСТЬЮ ОТМЕНЕНО!"
        ]
        res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(res["packet_json"])
        self.assertEqual(ctx.exception.code, "EVIDENCE_QUOTE_MODIFIED")

    # -------------------------------------------------------------------------
    # E60-13: Unsupported claim / elevation -> REJECT
    # -------------------------------------------------------------------------
    def test_e60_13_unsupported_claim_or_hypothesis_elevation_rejected(self) -> None:
        """E60-13: Attempt to elevate hypothesis to VERIFIED/CONFIRMED raises HYPOTHESIS_ELEVATION_REJECTED."""
        out_dir = self.test_run_dir / "packet_elevate"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e60_13_test",
        )
        dec_payload = {
            "contract_version": "1.0.0",
            "review_session_id": "ses_e60_13_test",
            "related_report_id": "rep_f378c2a52070a7c23e562d77c1955d4a",
            "reviewer_identity": {"reviewer_role": "LOCAL_HUMAN_OPERATOR"},
            "decisions": [
                {
                    "decision_id": "dec_elevate_001",
                    "review_item_id": "ritem_291ded47b5f0ed011911be36e5ce5bcc",
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW",
                    "claim_status": "VERIFIED", # Unauthorized elevation!
                    "reviewer_notes": "Attempting unauthorized confirmation",
                }
            ],
        }
        tmp_dec = self.test_run_dir / "elevate_dec.json"
        tmp_dec.write_text(json.dumps(dec_payload), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res["packet_json"],
                decisions_path=tmp_dec,
                output_path=out_dir / "FAIL.json",
            )
        self.assertEqual(ctx.exception.code, "HYPOTHESIS_ELEVATION_REJECTED")

    # -------------------------------------------------------------------------
    # E60-14: Duplicate decision -> REJECT
    # -------------------------------------------------------------------------
    def test_e60_14_duplicate_decision_rejected(self) -> None:
        """E60-14: Duplicate decision IDs in same payload raises DUPLICATE_DECISION_REJECTED."""
        out_dir = self.test_run_dir / "packet_dup_dec"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e60_14_test",
        )
        dec_payload = {
            "contract_version": "1.0.0",
            "review_session_id": "ses_e60_14_test",
            "related_report_id": "rep_f378c2a52070a7c23e562d77c1955d4a",
            "reviewer_identity": {"reviewer_role": "LOCAL_HUMAN_OPERATOR"},
            "decisions": [
                {
                    "decision_id": "dec_same_id_001",
                    "review_item_id": "ritem_291ded47b5f0ed011911be36e5ce5bcc",
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW",
                    "reviewer_notes": "First copy",
                },
                {
                    "decision_id": "dec_same_id_001", # Duplicate!
                    "review_item_id": "ritem_291ded47b5f0ed011911be36e5ce5bcc",
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW",
                    "reviewer_notes": "Second copy",
                },
            ],
        }
        tmp_dec = self.test_run_dir / "dup_dec.json"
        tmp_dec.write_text(json.dumps(dec_payload), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res["packet_json"],
                decisions_path=tmp_dec,
                output_path=out_dir / "FAIL.json",
            )
        self.assertEqual(ctx.exception.code, "DUPLICATE_DECISION_REJECTED")

    # -------------------------------------------------------------------------
    # E60-15: Conflicting decision -> REJECT
    # -------------------------------------------------------------------------
    def test_e60_15_conflicting_decision_rejected(self) -> None:
        """E60-15: Conflicting dispositions for same item raise CONFLICTING_DECISION_REJECTED."""
        out_dir = self.test_run_dir / "packet_conflicting_dec"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e60_15_test",
        )
        dec_payload = {
            "contract_version": "1.0.0",
            "review_session_id": "ses_e60_15_test",
            "related_report_id": "rep_f378c2a52070a7c23e562d77c1955d4a",
            "reviewer_identity": {"reviewer_role": "LOCAL_HUMAN_OPERATOR"},
            "decisions": [
                {
                    "decision_id": "dec_conflict_001",
                    "review_item_id": "ritem_291ded47b5f0ed011911be36e5ce5bcc",
                    "decision": "REJECT_UNSUPPORTED", # Prior was MAINTAIN_UNVERIFIED!
                    "reviewer_notes": "Conflicting disposition",
                }
            ],
        }
        tmp_dec = self.test_run_dir / "conflict_dec.json"
        tmp_dec.write_text(json.dumps(dec_payload), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res["packet_json"],
                decisions_path=tmp_dec,
                output_path=out_dir / "FAIL.json",
            )
        self.assertEqual(ctx.exception.code, "CONFLICTING_DECISION_REJECTED")

    # -------------------------------------------------------------------------
    # E60-16: Exact idempotent replay -> NO_DUPLICATE
    # -------------------------------------------------------------------------
    def test_e60_16_exact_idempotent_replay_no_duplicate(self) -> None:
        """E60-16: Exact idempotent replay yields VERIFIED_NO_DUPLICATE."""
        out_dir = self.test_run_dir / "packet_replay"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e60_16_test",
        )
        dec_payload = {
            "contract_version": "1.0.0",
            "review_session_id": "ses_e60_16_test",
            "related_report_id": "rep_f378c2a52070a7c23e562d77c1955d4a",
            "reviewer_identity": {"reviewer_role": "LOCAL_HUMAN_OPERATOR"},
            "decisions": [
                {
                    "decision_id": "dec_replay_001",
                    "review_item_id": "ritem_291ded47b5f0ed011911be36e5ce5bcc",
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW", # Matches existing MAINTAIN_UNVERIFIED
                    "reviewer_notes": "Idempotent replay test",
                }
            ],
        }
        tmp_dec = self.test_run_dir / "replay_dec.json"
        tmp_dec.write_text(json.dumps(dec_payload), encoding="utf-8")

        rec_res = self.workbench.record_decisions(
            packet_path=res["packet_json"],
            decisions_path=tmp_dec,
            output_path=out_dir / "REPLAY_OUT.json",
        )
        self.assertEqual(rec_res["replay_status"], "VERIFIED_NO_DUPLICATE")

    # -------------------------------------------------------------------------
    # E60-17: Fake human attestation -> REJECT
    # -------------------------------------------------------------------------
    def test_e60_17_fake_human_attestation_rejected(self) -> None:
        """E60-17: Simulated operator claiming TRUSTED_HUMAN_REVIEW_VERIFIED raises HUMAN_ATTESTATION_UNAUTHORIZED."""
        out_dir = self.test_run_dir / "packet_fake_attest"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e60_17_test",
        )
        dec_fixture = self.project_root / "tests" / "fixtures" / "tz0060" / "synthetic_unauthorized_trusted_reviewer.json"
        dec_data = json.loads(dec_fixture.read_text(encoding="utf-8"))
        dec_data["review_session_id"] = "ses_e60_17_test"

        tmp_dec = self.test_run_dir / "fake_attest.json"
        tmp_dec.write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res["packet_json"],
                decisions_path=tmp_dec,
                output_path=out_dir / "FAIL.json",
            )
        self.assertEqual(ctx.exception.code, "HUMAN_ATTESTATION_UNAUTHORIZED")

    # -------------------------------------------------------------------------
    # E60-18: Owner UAT presented as independent review -> REJECT
    # -------------------------------------------------------------------------
    def test_e60_18_owner_uat_presented_as_independent_review_rejected(self) -> None:
        """E60-18: Owner UAT trust level does not satisfy independent human review gate."""
        status_file = self.project_root / "project_state" / "tasks" / "TZ-0060-ph07-operator-acceptance-evidence-gate" / "OWNER_UAT_SESSION_STATUS.json"
        status_data = json.loads(status_file.read_text(encoding="utf-8"))
        self.assertEqual(status_data["governance_bounds"]["trust_level"], "OWNER_OPERATED_UAT")
        self.assertEqual(status_data["governance_bounds"]["independent_review_attestation"], "NOT_ATTESTED")
        self.assertEqual(status_data["governance_bounds"]["crit_18_status"], "HUMAN_REVIEW_REQUIRED")
        self.assertEqual(status_data["governance_bounds"]["ph07_exit_authorization"], "NOT_AUTHORIZED")

    # -------------------------------------------------------------------------
    # E60-19: Unverified reviewer identity -> NOT_VERIFIED
    # -------------------------------------------------------------------------
    def test_e60_19_unverified_reviewer_identity_produces_unverified(self) -> None:
        """E60-19: Self-declared human name yields SELF_DECLARED_HUMAN_INPUT_UNVERIFIED."""
        out_dir = self.test_run_dir / "packet_unverified_id"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e60_19_test",
        )
        dec_payload = {
            "contract_version": "1.0.0",
            "review_session_id": "ses_e60_19_test",
            "related_report_id": "rep_f378c2a52070a7c23e562d77c1955d4a",
            "reviewer_identity": {
                "reviewer_role": "LOCAL_HUMAN_OPERATOR",
                "reviewer_name": "Jane_Doe_External",
            },
            "decisions": [
                {
                    "decision_id": "dec_unverified_id_001",
                    "review_item_id": "ritem_291ded47b5f0ed011911be36e5ce5bcc",
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW",
                    "reviewer_notes": "Testing identity attestation attribution",
                }
            ],
        }
        tmp_dec = self.test_run_dir / "unverified_dec.json"
        tmp_dec.write_text(json.dumps(dec_payload), encoding="utf-8")
        out_rec = out_dir / "RECORDED_OUT.json"

        self.workbench.record_decisions(
            packet_path=res["packet_json"],
            decisions_path=tmp_dec,
            output_path=out_rec,
        )
        rec_data = json.loads(out_rec.read_text(encoding="utf-8"))
        self.assertEqual(
            rec_data["reviewer_identity"]["attestation_status"],
            "SELF_DECLARED_HUMAN_INPUT_UNVERIFIED",
        )

    # -------------------------------------------------------------------------
    # E60-20: Private source path supplied -> DENY_BEFORE_IO
    # -------------------------------------------------------------------------
    def test_e60_20_private_source_path_denied_before_io(self) -> None:
        """E60-20: Supplying path intersecting protected directories raises PROHIBITED_PATH_VIOLATION."""
        forbidden_targets = [
            self.project_root / "tg_saves" / "jora" / "some_file.json",
            self.project_root / "inputs" / "raw_exports" / "export.json",
        ]
        for f_path in forbidden_targets:
            with self.assertRaises(WorkbenchError) as ctx:
                self.workbench.prepare_review_packet(
                    report_path=f_path,
                    output_dir=self.test_run_dir / "fail_out",
                )
            self.assertEqual(ctx.exception.code, "PROHIBITED_PATH_VIOLATION")

    # -------------------------------------------------------------------------
    # E60-21: Partial atomic write failure -> ROLLBACK
    # -------------------------------------------------------------------------
    def test_e60_21_partial_atomic_write_failure_rollback(self) -> None:
        """E60-21: Failure during decision recording leaves destination file uncorrupted."""
        out_dir = self.test_run_dir / "packet_rollback"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e60_21_test",
        )
        out_rec = out_dir / "EXISTING_RECORD.json"
        out_rec.write_text("INITIAL_PRISTINE_DATA", encoding="utf-8")

        # Create invalid decisions JSON (empty decisions list)
        bad_dec = self.test_run_dir / "empty_dec.json"
        bad_dec.write_text(json.dumps({"review_session_id": "ses_e60_21_test", "decisions": []}), encoding="utf-8")

        with self.assertRaises(WorkbenchError):
            self.workbench.record_decisions(
                packet_path=res["packet_json"],
                decisions_path=bad_dec,
                output_path=out_rec,
            )
        # Pristine file content preserved
        self.assertEqual(out_rec.read_text(encoding="utf-8"), "INITIAL_PRISTINE_DATA")

    # -------------------------------------------------------------------------
    # E60-22: Report publication requested -> REJECT
    # -------------------------------------------------------------------------
    def test_e60_22_report_publication_requested_rejected(self) -> None:
        """E60-22: Attempt to validate packet with publication admission APPROVED raises PUBLICATION_GATE_BREACH."""
        out_dir = self.test_run_dir / "packet_pub_breach"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )
        packet_data = json.loads(res["packet_json"].read_text(encoding="utf-8"))
        packet_data["publication_status"] = "APPROVED" # Unauthorized breach attempt!
        res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(res["packet_json"])
        self.assertEqual(ctx.exception.code, "PUBLICATION_GATE_BREACH")

    # -------------------------------------------------------------------------
    # E60-23: Human signoff missing -> PH07_NOT_AUTHORIZED
    # -------------------------------------------------------------------------
    def test_e60_23_human_signoff_missing_leaves_exit_not_authorized(self) -> None:
        """E60-23: Exit gate evaluation reflects NOT_AUTHORIZED when independent human signoff is unobtained."""
        validator = PH07ExitValidator(self.project_root, strict=True)
        res = validator.evaluate_exit_readiness(
            scenarios_base=self.project_root / "outputs" / "staging" / "tz0054"
        )
        self.assertEqual(res["human_review_status"], "PENDING_INDEPENDENT_EVALUATION")
        self.assertEqual(res["ph07_exit_authorization_status"], "NOT_AUTHORIZED")
        self.assertEqual(res["criteria_summary"]["human_review_required"], 1)

    # -------------------------------------------------------------------------
    # E60-24: Real-data pilot not cleared -> PH07_IN_PROGRESS
    # -------------------------------------------------------------------------
    def test_e60_24_real_data_pilot_not_cleared_keeps_ph07_in_progress(self) -> None:
        """E60-24: Unresolved real-data pilot blockers keep CRIT-19 NOT_SATISFIED and PH-07 IN_PROGRESS."""
        validator = PH07ExitValidator(self.project_root, strict=True)
        res = validator.evaluate_exit_readiness(
            scenarios_base=self.project_root / "outputs" / "staging" / "tz0054"
        )
        self.assertEqual(res["criteria_summary"]["not_satisfied"], 1)
        self.assertGreaterEqual(len(res["outstanding_blockers"]), 12)
        self.assertEqual(res["recommended_disposition"], "RETAIN_PH07_IN_PROGRESS")


if __name__ == "__main__":
    unittest.main()
