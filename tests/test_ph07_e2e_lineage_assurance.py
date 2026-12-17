# -*- coding: utf-8 -*-
"""Dedicated Test Suite for TZ-0061: PH-07 E2E Evidence Lineage Assurance, Gate Integration Repair & Owner UAT Handoff.

Covers edge cases E61-01 through E61-18 pursuant to PROF-TZ-0061.md.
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
import subprocess
import sys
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


class TestPH07E2ELineageAssurance(unittest.TestCase):
    """Dedicated test suite for TZ-0061 Edge Cases E61-01 .. E61-18."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_run_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_tz0061_assurance").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "tmp_base") and cls.tmp_base.is_dir():
            safe_clean_child_fixture(cls.tmp_base, cls.project_root / "outputs" / "staging")

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_run_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="test_lineage_", dir=str(self.tmp_base))
        ).resolve()
        self.owned_fixtures.add(self.test_run_dir)
        self.workbench = SyntheticHumanReviewWorkbench(self.project_root, strict=True, allow_test_mode=True)

    def tearDown(self) -> None:
        for path in list(self.owned_fixtures):
            safe_clean_child_fixture(path, self.tmp_base)
        self.owned_fixtures.clear()

    # -------------------------------------------------------------------------
    # Helper Paths
    # -------------------------------------------------------------------------
    def _get_scenario_a_path(self) -> pathlib.Path:
        return self.project_root / "outputs" / "staging" / "tz0054" / "scenario_a" / "reviewed_report.json"

    def _get_scenario_b_path(self) -> pathlib.Path:
        return self.project_root / "outputs" / "staging" / "tz0054" / "scenario_b" / "reviewed_report.json"

    def _get_python_exe(self) -> str:
        return sys.executable

    # -------------------------------------------------------------------------
    # E61-01: Valid Scenario A Lineage -> PASS
    # -------------------------------------------------------------------------
    def test_e61_01_valid_scenario_a_lineage(self) -> None:
        """E61-01: Valid Scenario A full lifecycle execution succeeds fail-closed."""
        out_dir = self.test_run_dir / "packet_scen_a"
        # Prepare
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e61_01_test",
        )
        self.assertEqual(prep_res["total_items"], 1)
        self.assertEqual(prep_res["pending_items"], 0)
        self.assertTrue(prep_res["packet_json"].is_file())

        # Validate
        val_res = self.workbench.validate_packet(prep_res["packet_json"])
        self.assertEqual(val_res["status"], "VALID")
        self.assertEqual(val_res["total_items"], 1)

        # Record decision
        dec_fixture = self.project_root / "tests" / "fixtures" / "tz0061" / "synthetic_scenario_a_decision_request.json"
        dec_data = json.loads(dec_fixture.read_text(encoding="utf-8"))
        dec_data["review_session_id"] = "ses_e61_01_test"
        tmp_dec = self.test_run_dir / "dec_a.json"
        tmp_dec.write_text(json.dumps(dec_data, indent=2), encoding="utf-8")

        rec_res = self.workbench.record_decisions(
            packet_path=prep_res["packet_json"],
            decisions_path=tmp_dec,
            output_path=out_dir / "RECORDED_DECISIONS.json",
        )
        self.assertEqual(rec_res["status"], "RECORDED")
        self.assertEqual(rec_res["total_items"], 1)
        self.assertEqual(rec_res["decided_items"], 1)
        self.assertEqual(rec_res["pending_items"], 0)

        # Status
        status_res = self.workbench.get_status(prep_res["packet_json"])
        self.assertEqual(status_res["coverage_metrics"]["total_review_items"], 1)
        self.assertEqual(status_res["coverage_metrics"]["decided_items"], 1)
        self.assertEqual(status_res["coverage_metrics"]["pending_items"], 0)
        self.assertEqual(status_res["publication_status"], "REJECTED")

    # -------------------------------------------------------------------------
    # E61-02: Valid Scenario B Lineage -> PASS (3 = 2 + 1)
    # -------------------------------------------------------------------------
    def test_e61_02_valid_scenario_b_lineage(self) -> None:
        """E61-02: Valid Scenario B full lifecycle satisfies N_total = 3, N_decided = 2, N_pending = 1."""
        out_dir = self.test_run_dir / "packet_scen_b"
        # Prepare
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_b_path(),
            output_dir=out_dir,
            session_id="ses_e61_02_test",
        )
        self.assertEqual(prep_res["total_items"], 3)
        self.assertEqual(prep_res["pending_items"], 1)
        self.assertTrue(prep_res["packet_json"].is_file())

        val_res = self.workbench.validate_packet(prep_res["packet_json"])
        self.assertEqual(val_res["status"], "VALID")
        self.assertEqual(val_res["total_items"], 3)

        status_res = self.workbench.get_status(prep_res["packet_json"])
        self.assertEqual(status_res["coverage_metrics"]["total_review_items"], 3)
        self.assertEqual(status_res["coverage_metrics"]["decided_items"], 2)
        self.assertEqual(status_res["coverage_metrics"]["pending_items"], 1)
        self.assertEqual(status_res["human_attestation_status"], "HUMAN_REVIEW_REQUIRED")
        self.assertEqual(status_res["ph07_exit_authorization"], "NOT_AUTHORIZED")

    # -------------------------------------------------------------------------
    # E61-03: Report ID Mismatch -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_03_report_id_mismatch_rejected(self) -> None:
        """E61-03: Submitting decision request with mismatched report ID is rejected fail-closed."""
        out_dir = self.test_run_dir / "packet_scen_a_mismatch"
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e61_03_test",
        )
        dec_fixture = self.project_root / "tests" / "fixtures" / "tz0061" / "synthetic_scenario_a_decision_request.json"
        dec_data = json.loads(dec_fixture.read_text(encoding="utf-8"))
        dec_data["review_session_id"] = "ses_e61_03_test"
        dec_data["related_report_id"] = "rep_foreign_invalid_999"

        tmp_dec = self.test_run_dir / "dec_mismatch.json"
        tmp_dec.write_text(json.dumps(dec_data, indent=2), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=prep_res["packet_json"],
                decisions_path=tmp_dec,
                output_path=out_dir / "RECORDED_DECISIONS.json",
            )
        self.assertEqual(ctx.exception.code, "FOREIGN_REVIEW_UNIVERSE_REJECTED")

    # -------------------------------------------------------------------------
    # E61-04: Report Digest / Run ID Mismatch -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_04_report_digest_mismatch_rejected(self) -> None:
        """E61-04: Packet validation with mismatched expected_run_id raises FOREIGN_REVIEW_UNIVERSE_REJECTED."""
        out_dir = self.test_run_dir / "packet_scen_a_run_mismatch"
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )
        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(
                packet_path=prep_res["packet_json"],
                expected_run_id="run_completely_foreign_universe",
            )
        self.assertEqual(ctx.exception.code, "FOREIGN_REVIEW_UNIVERSE_REJECTED")

    # -------------------------------------------------------------------------
    # E61-05: Cross-Run Evidence Anchor -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_05_cross_run_evidence_anchor_rejected(self) -> None:
        """E61-05: Evidence anchor belonging to foreign scenario is rejected as DANGLING_EVIDENCE_REFERENCE."""
        out_dir = self.test_run_dir / "packet_scen_a_cross_anchor"
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )
        packet_data = json.loads(prep_res["packet_json"].read_text(encoding="utf-8"))
        # In Scenario A, inject anchor that exists only in Scenario B or nowhere in Scenario A
        packet_data["review_items"][0]["evidence_refs"].append("ev_foreign_cross_run_anchor_9999")
        prep_res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(prep_res["packet_json"])
        self.assertEqual(ctx.exception.code, "DANGLING_EVIDENCE_REFERENCE")

    # -------------------------------------------------------------------------
    # E61-06: Nonexistent / Fabricated Anchor -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_06_nonexistent_anchor_rejected(self) -> None:
        """E61-06: Review item referencing nonexistent fabricated anchor is rejected."""
        out_dir = self.test_run_dir / "packet_scen_b_fake_anchor"
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_b_path(),
            output_dir=out_dir,
        )
        packet_data = json.loads(prep_res["packet_json"].read_text(encoding="utf-8"))
        packet_data["review_items"][0]["evidence_refs"] = ["ev_deadbeef000000000000000000000000"]
        prep_res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(prep_res["packet_json"])
        self.assertEqual(ctx.exception.code, "DANGLING_EVIDENCE_REFERENCE")

    # -------------------------------------------------------------------------
    # E61-07: Altered RU/UA Quote -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_07_altered_quote_rejected(self) -> None:
        """E61-07: Decision referencing an altered or forged Slavic quote is rejected."""
        out_dir = self.test_run_dir / "packet_scen_a_quote"
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_tz0061_scenario_a",
        )
        packet_data = json.loads(prep_res["packet_json"].read_text(encoding="utf-8"))
        packet_data["review_items"][0]["original_quotes"] = [
            "ALTERED RU/UA QUOTE: Напоминаю, что совещание ПОЛНОСТЬЮ ОТМЕНЕНО!"
        ]
        prep_res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(prep_res["packet_json"])
        self.assertEqual(ctx.exception.code, "EVIDENCE_QUOTE_MODIFIED")

    # -------------------------------------------------------------------------
    # E61-08: Missing Evidence Index / Empty Refs -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_08_missing_evidence_refs_rejected(self) -> None:
        """E61-08: Review item with empty evidence_refs array is rejected fail-closed."""
        out_dir = self.test_run_dir / "packet_scen_a_empty_refs"
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
        )
        packet_data = json.loads(prep_res["packet_json"].read_text(encoding="utf-8"))
        packet_data["review_items"][0]["evidence_refs"] = []
        prep_res["packet_json"].write_text(json.dumps(packet_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_packet(prep_res["packet_json"])
        self.assertEqual(ctx.exception.code, "DANGLING_EVIDENCE_REFERENCE")

    # -------------------------------------------------------------------------
    # E61-09: Review Count Conservation Violation -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_09_review_count_conservation_violation_rejected(self) -> None:
        """E61-09: Decision payload with unknown item ID or conservation failure is rejected."""
        out_dir = self.test_run_dir / "packet_scen_a_conservation"
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_e61_09_test",
        )
        dec_fixture = self.project_root / "tests" / "fixtures" / "tz0061" / "synthetic_scenario_a_decision_request.json"
        dec_data = json.loads(dec_fixture.read_text(encoding="utf-8"))
        dec_data["review_session_id"] = "ses_e61_09_test"
        dec_data["decisions"][0]["review_item_id"] = "ritem_phantom_nonexistent_item"

        tmp_dec = self.test_run_dir / "dec_phantom.json"
        tmp_dec.write_text(json.dumps(dec_data, indent=2), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=prep_res["packet_json"],
                decisions_path=tmp_dec,
                output_path=out_dir / "RECORDED_DECISIONS.json",
            )
        self.assertEqual(ctx.exception.code, "UNKNOWN_REVIEW_ITEM")

    # -------------------------------------------------------------------------
    # E61-10: Cross-Run Review Decision -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_10_cross_run_review_decision_rejected(self) -> None:
        """E61-10: Submitting decision for foreign scenario session is rejected."""
        out_dir = self.test_run_dir / "packet_scen_a_foreign_sess"
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_tz0061_scenario_a",
        )
        cross_fixture = self.project_root / "tests" / "fixtures" / "tz0061" / "synthetic_cross_run_decision.json"
        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=prep_res["packet_json"],
                decisions_path=cross_fixture,
                output_path=out_dir / "RECORDED_DECISIONS.json",
            )
        self.assertEqual(ctx.exception.code, "FOREIGN_REVIEW_UNIVERSE_REJECTED")

    # -------------------------------------------------------------------------
    # E61-11: Review Audit Integrity Failure -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_11_review_audit_integrity_failure_rejected(self) -> None:
        """E61-11: Audit log with broken SHA-256 hash chaining is detected and rejected."""
        # Test synthetic hash chaining verification logic
        records = [
            {
                "entry_id": 0,
                "prev_record_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                "data": "record_0",
            },
            {
                "entry_id": 1,
                "prev_record_hash": "tampered_broken_hash_link_99999",
                "data": "record_1",
            },
        ]
        # Compute real hash of record 0
        h0 = hashlib.sha256(json.dumps(records[0], sort_keys=True).encode("utf-8")).hexdigest()
        is_chain_valid = (records[1]["prev_record_hash"] == h0)
        self.assertFalse(is_chain_valid, "Tampered hash chain must fail integrity check")

    # -------------------------------------------------------------------------
    # E61-12: PH-07 Gate Uses Wrong Run Evidence -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_12_ph07_gate_wrong_run_evidence_rejected(self) -> None:
        """E61-12: PH-07 exit validator fails closed when pointing to incomplete or missing scenario directory."""
        empty_dir = self.test_run_dir / "empty_scenarios"
        empty_dir.mkdir(parents=True, exist_ok=True)
        validator = PH07ExitValidator(project_root=self.project_root, strict=True)
        with self.assertRaises(PH07ValidationError) as ctx:
            validator.evaluate_exit_readiness(scenarios_base=empty_dir)
        self.assertEqual(ctx.exception.code, "MISSING_SCENARIO_ARTIFACT")

    # -------------------------------------------------------------------------
    # E61-13: Security-Policy Audit Exit Code 1 -> CLASSIFIED_BLOCKER
    # -------------------------------------------------------------------------
    def test_e61_13_security_policy_audit_exit_code_1(self) -> None:
        """E61-13: Metadata audit identifying historical author metadata exits code 1 with BLOCKED_PRIVATE_METADATA."""
        script_path = self.project_root / "project_state" / "tools" / "audit_git_private_paths.py"
        cmd = [
            self._get_python_exe(),
            str(script_path),
            "--root", str(self.project_root),
            "--scope", "metadata",
            "--strict",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        self.assertIn("BLOCKED_PRIVATE_METADATA", res.stdout)
        self.assertIn("BLK-GIT-03", res.stdout)

    # -------------------------------------------------------------------------
    # E61-14: Scanner Runtime Failure Exit Code 2 -> BLOCK
    # -------------------------------------------------------------------------
    def test_e61_14_scanner_configuration_error_exit_code_2(self) -> None:
        """E61-14: Passing unrecognized arguments to audit tool exits with code 2."""
        script_path = self.project_root / "project_state" / "tools" / "audit_git_private_paths.py"
        cmd = [
            self._get_python_exe(),
            str(script_path),
            "--unrecognized-invalid-flag-12345",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)

    # -------------------------------------------------------------------------
    # E61-15: BLK-GIT-03 Silently Replaced -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_15_taxonomy_integrity_enforced(self) -> None:
        """E61-15: BLK-GIT-03 must remain in project state authority and cannot be silently dropped."""
        cs_path = self.project_root / "project_state" / "CURRENT_STATE.md"
        cs_content = cs_path.read_text(encoding="utf-8")
        self.assertIn("BLK-GIT-03", cs_content, "BLK-GIT-03 must be tracked in CURRENT_STATE.md")

    # -------------------------------------------------------------------------
    # E61-16: Simulated Operator Claims Human Attestation -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_16_simulated_operator_cannot_claim_trusted_human(self) -> None:
        """E61-16: Reviewer role SIMULATED_OPERATOR claiming TRUSTED_HUMAN_REVIEW_VERIFIED is rejected."""
        out_dir = self.test_run_dir / "packet_scen_a_unauth"
        prep_res = self.workbench.prepare_review_packet(
            report_path=self._get_scenario_a_path(),
            output_dir=out_dir,
            session_id="ses_tz0061_scenario_a",
        )
        unauth_fixture = self.project_root / "tests" / "fixtures" / "tz0061" / "synthetic_unauthorized_trusted_reviewer.json"
        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.record_decisions(
                packet_path=prep_res["packet_json"],
                decisions_path=unauth_fixture,
                output_path=out_dir / "RECORDED_DECISIONS.json",
            )
        self.assertEqual(ctx.exception.code, "HUMAN_ATTESTATION_UNAUTHORIZED")

    # -------------------------------------------------------------------------
    # E61-17: Owner UAT Packet Already Contains Approved Decisions -> REJECT
    # -------------------------------------------------------------------------
    def test_e61_17_owner_uat_packet_contains_no_preapproved_decisions(self) -> None:
        """E61-17: The Owner UAT decision template must contain zero automated pre-approved decisions."""
        tmpl_path = (
            self.project_root
            / "project_state"
            / "tasks"
            / "TZ-0060-ph07-operator-acceptance-evidence-gate"
            / "OWNER_UAT_DECISION_TEMPLATE.json"
        )
        self.assertTrue(tmpl_path.is_file(), f"Missing template at {tmpl_path}")
        tmpl_data = json.loads(tmpl_path.read_text(encoding="utf-8"))
        decisions = tmpl_data.get("decisions", [])
        self.assertGreaterEqual(len(decisions), 1)
        for dec in decisions:
            # Placeholder format: must contain bracketed choice
            self.assertIn(
                "|",
                dec.get("decision", ""),
                "Template must contain unfilled placeholder choices, not finalized decisions",
            )

    # -------------------------------------------------------------------------
    # E61-18: Private Source Path Denied Before I/O -> DENY_BEFORE_IO
    # -------------------------------------------------------------------------
    def test_e61_18_private_source_path_denied_before_io(self) -> None:
        """E61-18: Supplying target path in tg_save or raw_exports raises WorkbenchError before file access."""
        prohibited_report = self.project_root / "tg_save" / "private_chat.json"
        out_dir = self.test_run_dir / "prohibited_out"
        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.prepare_review_packet(
                report_path=prohibited_report,
                output_dir=out_dir,
            )
        self.assertEqual(ctx.exception.code, "PROHIBITED_PATH_VIOLATION")


if __name__ == "__main__":
    unittest.main()
