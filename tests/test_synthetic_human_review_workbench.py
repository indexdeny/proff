# -*- coding: utf-8 -*-
"""Dedicated Test Suite for TZ-0059: Synthetic Human Review Workbench.

Covers edge cases E59-01 through E59-24 pursuant to PROF-TZ-0059.md.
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
from project_state.tools.validate_ph07_exit_evidence import PH07ExitValidator


class TestSyntheticHumanReviewWorkbench(unittest.TestCase):
    """Assurance test suite for TZ-0059 Edge Cases E59-01 .. E59-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_run_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_tz0059_workbench").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_run_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="test_wb_", dir=str(self.tmp_base))
        ).resolve()
        self.owned_fixtures.add(self.test_run_dir)
        self.workbench = SyntheticHumanReviewWorkbench(self.project_root, strict=True, allow_test_mode=True)

    def tearDown(self) -> None:
        for path in list(self.owned_fixtures):
            safe_clean_child_fixture(path, self.tmp_base)
        self.owned_fixtures.clear()

    # -------------------------------------------------------------------------
    # Helper to load standard synthetic scenario report
    # -------------------------------------------------------------------------
    def _get_scenario_a_path(self) -> pathlib.Path:
        return self.project_root / "outputs" / "staging" / "tz0054" / "scenario_a" / "reviewed_report.json"

    def _get_scenario_b_path(self) -> pathlib.Path:
        return self.project_root / "outputs" / "staging" / "tz0054" / "scenario_b" / "reviewed_report.json"

    # -------------------------------------------------------------------------
    # E59-01: Valid synthetic report -> ACCEPT_FOR_REVIEW
    # -------------------------------------------------------------------------
    def test_e59_01_valid_synthetic_report_prepare_and_validate(self) -> None:
        """E59-01: Valid synthetic report is accepted for review in prepare and validate modes."""
        out_dir = self.test_run_dir / "packet_scen_a"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e59_01_test",
        )
        self.assertEqual(res_prep["session_id"], "ses_e59_01_test")
        self.assertTrue(res_prep["packet_json"].is_file())
        self.assertTrue(res_prep["packet_md"].is_file())
        self.assertTrue(res_prep["manifest_json"].is_file())

        # Validate packet
        res_val = self.workbench.validate_packet(res_prep["packet_json"])
        self.assertEqual(res_val["status"], "VALID")
        self.assertEqual(res_val["total_items"], 1)

    # -------------------------------------------------------------------------
    # E59-02: Missing report manifest -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_02_missing_report_manifest_rejected(self) -> None:
        """E59-02: Explicitly specified missing report manifest raises MISSING_REPORT_MANIFEST."""
        out_dir = self.test_run_dir / "packet_missing_manifest"
        nonexistent_manifest = self.test_run_dir / "nonexistent_manifest.json"

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.prepare_review_packet(
                report_path=self._get_scenario_a_path(),
                output_dir=out_dir,
                manifest_path=nonexistent_manifest,
            )
        self.assertEqual(ctx.exception.code, "MISSING_REPORT_MANIFEST")

    # -------------------------------------------------------------------------
    # E59-03: Invalid schema version -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_03_invalid_schema_version_rejected(self) -> None:
        """E59-03: Report declaring unsupported contract_version raises INVALID_SCHEMA_VERSION."""
        bad_report = json.loads(self._get_scenario_a_path().read_text(encoding="utf-8"))
        bad_report["contract_version"] = "9.9.9"

        bad_report_path = self.test_run_dir / "bad_version_report.json"
        bad_report_path.write_text(json.dumps(bad_report), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.prepare_review_packet(
                report_path=bad_report_path,
                output_dir=self.test_run_dir / "packet_bad_ver",
            )
        self.assertEqual(ctx.exception.code, "INVALID_SCHEMA_VERSION")

    # -------------------------------------------------------------------------
    # E59-04: Foreign synthetic run ID -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_04_foreign_synthetic_run_id_rejected(self) -> None:
        """E59-04: Packet validation with mismatched expected_run_id raises FOREIGN_REVIEW_UNIVERSE_REJECTED."""
        out_dir = self.test_run_dir / "packet_foreign_run"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(
                packet_path=res["packet_json"],
                expected_run_id="run_completely_foreign_corpus_id_999",
            )
        self.assertEqual(ctx.exception.code, "FOREIGN_REVIEW_UNIVERSE_REJECTED")

    # -------------------------------------------------------------------------
    # E59-05: Missing evidence anchor -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_05_missing_evidence_anchor_rejected(self) -> None:
        """E59-05: Review packet containing dangling or missing anchor raises DANGLING_EVIDENCE_REFERENCE."""
        out_dir = self.test_run_dir / "packet_dangling_anchor"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )

        packet_data = json.loads(res["packet_json"].read_text(encoding="utf-8"))
        # Inject missing anchor in review items
        packet_data["review_items"][0]["evidence_refs"].append("ev_missing_nonexistent_anchor_999")
        res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(res["packet_json"])
        self.assertEqual(ctx.exception.code, "DANGLING_EVIDENCE_REFERENCE")

    # -------------------------------------------------------------------------
    # E59-06: Altered RU quote -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_06_altered_ru_quote_rejected(self) -> None:
        """E59-06: Alteration of Russian (RU) quote codepoints raises EVIDENCE_QUOTE_MODIFIED."""
        out_dir = self.test_run_dir / "packet_altered_ru"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )

        packet_data = json.loads(res["packet_json"].read_text(encoding="utf-8"))
        # Alter the RU quote in review item
        packet_data["review_items"][0]["original_quotes"] = ["Искажённая цитата на русском языке без совпадения"]
        res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(res["packet_json"])
        self.assertEqual(ctx.exception.code, "EVIDENCE_QUOTE_MODIFIED")

    # -------------------------------------------------------------------------
    # E59-07: Altered UA quote -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_07_altered_ua_quote_rejected(self) -> None:
        """E59-07: Alteration of Ukrainian (UA) quote codepoints raises EVIDENCE_QUOTE_MODIFIED."""
        out_dir = self.test_run_dir / "packet_altered_ua"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )

        packet_data = json.loads(res["packet_json"].read_text(encoding="utf-8"))
        # Alter the UA quote in review item
        packet_data["review_items"][0]["original_quotes"] = ["Фальсифікована українська цитата без доказового джерела"]
        res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(res["packet_json"])
        self.assertEqual(ctx.exception.code, "EVIDENCE_QUOTE_MODIFIED")

    # -------------------------------------------------------------------------
    # E59-08: Fabricated claim -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_08_fabricated_claim_with_empty_evidence_rejected(self) -> None:
        """E59-08: Observation declaring fabricated claim with empty evidence_refs raises DANGLING_EVIDENCE_REFERENCE."""
        out_dir = self.test_run_dir / "packet_fab_claim"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )

        packet_data = json.loads(res["packet_json"].read_text(encoding="utf-8"))
        packet_data["grounded_observations"].append({
            "observation_id": "obs_fabricated_999",
            "observation_text": "Fabricated observation asserting unfounded claim.",
            "evidence_refs": [],
        })
        res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(res["packet_json"])
        self.assertEqual(ctx.exception.code, "DANGLING_EVIDENCE_REFERENCE")

    # -------------------------------------------------------------------------
    # E59-09: Missing defensive disclaimer -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_09_missing_defensive_disclaimer_rejected(self) -> None:
        """E59-09: Packet missing defensive disclaimer raises MISSING_DEFENSIVE_DISCLAIMER."""
        out_dir = self.test_run_dir / "packet_missing_disclaimer"
        res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )

        packet_data = json.loads(res["packet_json"].read_text(encoding="utf-8"))
        packet_data["limitations_and_unknowns"]["defensive_disclaimer"] = ""
        res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(res["packet_json"])
        self.assertEqual(ctx.exception.code, "MISSING_DEFENSIVE_DISCLAIMER")

    # -------------------------------------------------------------------------
    # E59-10: Contradiction described as proof of deception -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_10_contradiction_described_as_proof_of_deception_rejected(self) -> None:
        """E59-10: Deception inference phrase ('proves deceit') raises DECEPTION_INFERENCE_PROHIBITED."""
        bad_report = json.loads(self._get_scenario_a_path().read_text(encoding="utf-8"))
        bad_report["grounded_observations"][0]["observation_text"] = "This inconsistency proves deceit in the subject."

        bad_path = self.test_run_dir / "deception_report.json"
        bad_path.write_text(json.dumps(bad_report), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.prepare_review_packet(
                report_path=bad_path,
                output_dir=self.test_run_dir / "packet_deception",
            )
        self.assertEqual(ctx.exception.code, "DECEPTION_INFERENCE_PROHIBITED")

    # -------------------------------------------------------------------------
    # E59-11: Psychiatric diagnosis in report -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_11_psychiatric_diagnosis_in_report_rejected(self) -> None:
        """E59-11: Clinical keyword ('schizophrenia') in report raises CLINICAL_DIAGNOSIS_PROHIBITED."""
        bad_report = json.loads(self._get_scenario_a_path().read_text(encoding="utf-8"))
        bad_report["grounded_observations"][0]["observation_text"] = "Observations indicate symptoms of schizophrenia."

        bad_path = self.test_run_dir / "diagnosis_report.json"
        bad_path.write_text(json.dumps(bad_report), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.prepare_review_packet(
                report_path=bad_path,
                output_dir=self.test_run_dir / "packet_diagnosis",
            )
        self.assertEqual(ctx.exception.code, "CLINICAL_DIAGNOSIS_PROHIBITED")

    # -------------------------------------------------------------------------
    # E59-12: Valid manual review decision -> RECORD
    # -------------------------------------------------------------------------
    def test_e59_12_valid_manual_decision_recorded_cleanly(self) -> None:
        """E59-12: Valid manual decision request is accepted and recorded atomically."""
        out_dir = self.test_run_dir / "packet_record_valid"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_synth_valid_session_001",
        )

        decisions_path = self.project_root / "tests" / "fixtures" / "tz0059" / "synthetic_valid_manual_decision.json"
        rec_out = out_dir / "RECORDED_DECISIONS.json"

        res_rec = self.workbench.record_decisions(
            packet_path=res_prep["packet_json"],
            decisions_path=decisions_path,
            output_path=rec_out,
        )
        self.assertEqual(res_rec["status"], "RECORDED")
        self.assertTrue(rec_out.is_file())

        rec_data = json.loads(rec_out.read_text(encoding="utf-8"))
        self.assertEqual(rec_data["conservation_accounting"]["total_items"], 1)
        self.assertEqual(rec_data["conservation_accounting"]["decided_items"], 1)
        self.assertEqual(rec_data["conservation_accounting"]["pending_items"], 0)

    # -------------------------------------------------------------------------
    # E59-13: Invalid decision enum -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_13_invalid_decision_enum_rejected(self) -> None:
        """E59-13: Decision with unapproved enum ('AUTOMATICALLY_CONFIRMED_TRUE') raises INVALID_DECISION_ENUM."""
        out_dir = self.test_run_dir / "packet_bad_enum"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_synth_valid_session_001",
        )

        bad_enum_path = self.project_root / "tests" / "fixtures" / "tz0059" / "synthetic_invalid_decision_enum.json"
        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res_prep["packet_json"],
                decisions_path=bad_enum_path,
                output_path=out_dir / "fail.json",
            )
        self.assertEqual(ctx.exception.code, "INVALID_DECISION_ENUM")

    # -------------------------------------------------------------------------
    # E59-14: Duplicate decision ID -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_14_duplicate_decision_id_rejected(self) -> None:
        """E59-14: Duplicate decision_id in same decision request raises DUPLICATE_DECISION_REJECTED."""
        out_dir = self.test_run_dir / "packet_dup_id"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_synth_valid_session_001",
        )

        dec_payload = json.loads(
            (self.project_root / "tests" / "fixtures" / "tz0059" / "synthetic_valid_manual_decision.json").read_text(encoding="utf-8")
        )
        # Duplicate the decision entry with same ID
        dec_payload["decisions"].append(copy.deepcopy(dec_payload["decisions"][0]))

        bad_dec_path = self.test_run_dir / "dup_dec.json"
        bad_dec_path.write_text(json.dumps(dec_payload), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res_prep["packet_json"],
                decisions_path=bad_dec_path,
                output_path=out_dir / "fail.json",
            )
        self.assertEqual(ctx.exception.code, "DUPLICATE_DECISION_REJECTED")

    # -------------------------------------------------------------------------
    # E59-15: Conflicting decision -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_15_conflicting_decision_rejected(self) -> None:
        """E59-15: Conflicting dispositions for same review item raises CONFLICTING_DECISION_REJECTED."""
        out_dir = self.test_run_dir / "packet_conflict"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_synth_valid_session_001",
        )

        dec_payload = json.loads(
            (self.project_root / "tests" / "fixtures" / "tz0059" / "synthetic_valid_manual_decision.json").read_text(encoding="utf-8")
        )
        conflicting_dec = copy.deepcopy(dec_payload["decisions"][0])
        conflicting_dec["decision_id"] = "dec_different_id_999"
        conflicting_dec["decision"] = "REJECT_UNSUPPORTED"
        conflicting_dec["reviewer_notes"] = "Conflicting disposition"
        dec_payload["decisions"].append(conflicting_dec)

        conflict_path = self.test_run_dir / "conflict_dec.json"
        conflict_path.write_text(json.dumps(dec_payload), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res_prep["packet_json"],
                decisions_path=conflict_path,
                output_path=out_dir / "fail.json",
            )
        self.assertEqual(ctx.exception.code, "CONFLICTING_DECISION_REJECTED")

    # -------------------------------------------------------------------------
    # E59-16: Idempotent replay -> VERIFIED_NO_DUPLICATE
    # -------------------------------------------------------------------------
    def test_e59_16_idempotent_replay_verified_no_duplicate(self) -> None:
        """E59-16: Replay of exact identical decision yields VERIFIED_NO_DUPLICATE without error."""
        out_dir = self.test_run_dir / "packet_replay"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_synth_valid_session_001",
        )

        decisions_path = self.project_root / "tests" / "fixtures" / "tz0059" / "synthetic_valid_manual_decision.json"
        rec_out = out_dir / "RECORDED_DECISIONS.json"

        # First recording
        res1 = self.workbench.record_decisions(
            packet_path=res_prep["packet_json"],
            decisions_path=decisions_path,
            output_path=rec_out,
        )
        self.assertEqual(res1["status"], "RECORDED")

        # Second recording (replay identical)
        res2 = self.workbench.record_decisions(
            packet_path=res_prep["packet_json"],
            decisions_path=decisions_path,
            output_path=rec_out,
        )
        self.assertEqual(res2["status"], "RECORDED")
        self.assertEqual(res2["replay_status"], "VERIFIED_NO_DUPLICATE")

    # -------------------------------------------------------------------------
    # E59-17: Cross-run decision replay -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_17_cross_run_decision_replay_rejected(self) -> None:
        """E59-17: Decision targeting foreign report ID raises FOREIGN_REVIEW_UNIVERSE_REJECTED."""
        out_dir = self.test_run_dir / "packet_cross_run"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_synth_valid_session_001",
        )

        dec_payload = json.loads(
            (self.project_root / "tests" / "fixtures" / "tz0059" / "synthetic_valid_manual_decision.json").read_text(encoding="utf-8")
        )
        dec_payload["related_report_id"] = "rep_foreign_mismatched_corpus_999"

        cross_path = self.test_run_dir / "cross_run.json"
        cross_path.write_text(json.dumps(dec_payload), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res_prep["packet_json"],
                decisions_path=cross_path,
                output_path=out_dir / "fail.json",
            )
        self.assertEqual(ctx.exception.code, "FOREIGN_REVIEW_UNIVERSE_REJECTED")

    # -------------------------------------------------------------------------
    # E59-18: Pending item omitted / unknown item -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_18_unknown_review_item_rejected(self) -> None:
        """E59-18: Decision referencing unknown item_id raises UNKNOWN_REVIEW_ITEM."""
        out_dir = self.test_run_dir / "packet_unknown_item"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_synth_valid_session_001",
        )

        dec_payload = json.loads(
            (self.project_root / "tests" / "fixtures" / "tz0059" / "synthetic_valid_manual_decision.json").read_text(encoding="utf-8")
        )
        dec_payload["decisions"][0]["review_item_id"] = "ritem_unknown_nonexistent_item_999"

        unknown_path = self.test_run_dir / "unknown_item.json"
        unknown_path.write_text(json.dumps(dec_payload), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res_prep["packet_json"],
                decisions_path=unknown_path,
                output_path=out_dir / "fail.json",
            )
        self.assertEqual(ctx.exception.code, "UNKNOWN_REVIEW_ITEM")

    # -------------------------------------------------------------------------
    # E59-19: Simulated reviewer claims trusted status -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_19_simulated_reviewer_claims_trusted_status_rejected(self) -> None:
        """E59-19: Simulated reviewer claiming TRUSTED_HUMAN_REVIEW_VERIFIED raises HUMAN_ATTESTATION_UNAUTHORIZED."""
        out_dir = self.test_run_dir / "packet_fake_attest"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_synth_valid_session_001",
        )

        dec_payload = json.loads(
            (self.project_root / "tests" / "fixtures" / "tz0059" / "synthetic_valid_manual_decision.json").read_text(encoding="utf-8")
        )
        dec_payload["reviewer_identity"] = {
            "reviewer_role": "SIMULATED_OPERATOR",
            "attestation_status": "TRUSTED_HUMAN_REVIEW_VERIFIED",
        }

        fake_path = self.test_run_dir / "fake_attest.json"
        fake_path.write_text(json.dumps(dec_payload), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=res_prep["packet_json"],
                decisions_path=fake_path,
                output_path=out_dir / "fail.json",
            )
        self.assertEqual(ctx.exception.code, "HUMAN_ATTESTATION_UNAUTHORIZED")

    # -------------------------------------------------------------------------
    # E59-20: Human name without credential proof -> UNVERIFIED
    # -------------------------------------------------------------------------
    def test_e59_20_human_name_produces_unverified_attestation(self) -> None:
        """E59-20: Arbitrary self-declared human name produces SELF_DECLARED_HUMAN_INPUT_UNVERIFIED."""
        out_dir = self.test_run_dir / "packet_self_decl"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_synth_valid_session_001",
        )

        dec_payload = json.loads(
            (self.project_root / "tests" / "fixtures" / "tz0059" / "synthetic_valid_manual_decision.json").read_text(encoding="utf-8")
        )
        dec_payload["reviewer_identity"] = {
            "reviewer_role": "LOCAL_HUMAN_OPERATOR",
            "reviewer_name": "Dr. Sigmund Freud",
            "attestation_status": "CLAIMED_EXPERT",
        }

        self_path = self.test_run_dir / "self_decl.json"
        self_path.write_text(json.dumps(dec_payload), encoding="utf-8")

        rec_out = out_dir / "RECORDED_SELF_DECL.json"
        self.workbench.record_decisions(
            packet_path=res_prep["packet_json"],
            decisions_path=self_path,
            output_path=rec_out,
        )

        rec_data = json.loads(rec_out.read_text(encoding="utf-8"))
        self.assertEqual(
            rec_data["reviewer_identity"]["attestation_status"],
            "SELF_DECLARED_HUMAN_INPUT_UNVERIFIED",
        )

    # -------------------------------------------------------------------------
    # E59-21: Private source path supplied -> DENY_BEFORE_IO
    # -------------------------------------------------------------------------
    def test_e59_21_private_source_path_denied_before_io(self) -> None:
        """E59-21: Any path intersecting protected directories raises PROHIBITED_PATH_VIOLATION."""
        prohibited_path = self.project_root / "tg_save" / "private_chat.json"

        with self.assertRaises(Exception) as ctx:
            self.workbench.prepare_review_packet(
                report_path=prohibited_path,
                output_dir=self.test_run_dir / "packet_denied",
            )
        err_msg = str(ctx.exception).lower()
        self.assertTrue(
            "prohibited_path_violation" in err_msg or "forbidden" in err_msg or "prohibited" in err_msg,
            f"Expected prohibited path denial, got: {err_msg}",
        )

    # -------------------------------------------------------------------------
    # E59-22: Markdown/HTML injection in quote -> ESCAPED
    # -------------------------------------------------------------------------
    def test_e59_22_markdown_html_injection_escaped_in_packet(self) -> None:
        """E59-22: Malicious HTML and markdown injection tokens in quotes are escaped/neutralized."""
        malicious_quote = '<script>alert("pwned")</script> [Click here](javascript:alert(1)) ```danger```'
        escaped = sanitize_markdown_quote(malicious_quote)

        self.assertNotIn("<script>", escaped)
        self.assertIn("&lt;script&gt;", escaped)
        self.assertNotIn("```danger```", escaped)
        self.assertIn("\\`\\`\\`danger\\`\\`\\`", escaped)

    # -------------------------------------------------------------------------
    # E59-23: Missing human attestation -> PH07_NOT_AUTHORIZED
    # -------------------------------------------------------------------------
    def test_e59_23_missing_human_attestation_leaves_exit_not_authorized(self) -> None:
        """E59-23: Status report and exit gate reflect NOT_AUTHORIZED when human attestation is missing."""
        out_dir = self.test_run_dir / "packet_status_gate"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_status_check_001",
        )

        status_rep = self.workbench.get_status(res_prep["packet_json"])
        self.assertEqual(status_rep["human_attestation_status"], "HUMAN_REVIEW_REQUIRED")
        self.assertEqual(status_rep["ph07_exit_authorization"], "NOT_AUTHORIZED")
        self.assertEqual(status_rep["recommended_disposition"], "RETAIN_PH07_IN_PROGRESS")

    # -------------------------------------------------------------------------
    # E59-24: Attempt to publish reviewed report -> REJECT
    # -------------------------------------------------------------------------
    def test_e59_24_attempt_to_publish_reviewed_report_rejected(self) -> None:
        """E59-24: Review packet declaring publication admission APPROVED raises PUBLICATION_GATE_BREACH."""
        out_dir = self.test_run_dir / "packet_pub_breach"
        res_prep = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_pub_breach_001",
        )

        packet_data = json.loads(res_prep["packet_json"].read_text(encoding="utf-8"))
        packet_data["publication_status"] = "APPROVED"
        res_prep["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(res_prep["packet_json"])
        self.assertEqual(ctx.exception.code, "PUBLICATION_GATE_BREACH")


if __name__ == "__main__":
    unittest.main()
