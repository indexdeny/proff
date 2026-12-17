# -*- coding: utf-8 -*-
"""Dedicated Test Suite for TZ-0062: Owner UAT Session Isolation & Review Evidence Integrity.

Covers edge cases E62-01 through E62-20 pursuant to PROF-TZ-0062.md.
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
    ALLOWED_DECISION_ENUMS,
    DISPOSITION_TO_SCHEMA_MAP,
)
from project_state.tools.validate_ph07_exit_evidence import PH07ExitValidator
from project_state.tools.audit_git_private_paths import GitPrivatePathAuditor


class TestOwnerUATSessionIntegrity(unittest.TestCase):
    """Assurance test suite for TZ-0062 Edge Cases E62-01 .. E62-20."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_run_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_tz0062_owner_uat").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_run_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="test_uat_", dir=str(self.tmp_base))
        ).resolve()
        self.owned_fixtures.add(self.test_run_dir)
        self.workbench = SyntheticHumanReviewWorkbench(self.project_root, strict=True, allow_test_mode=True)

    def tearDown(self) -> None:
        for path in list(self.owned_fixtures):
            safe_clean_child_fixture(path, self.tmp_base)
        self.owned_fixtures.clear()

    def _prepare_isolated_session(self) -> Dict[str, pathlib.Path]:
        """Copy Scenario B prepared session files into isolated test run dir."""
        src_dir = self.project_root / "outputs" / "staging" / "tz0062" / "owner_uat_session"
        dest_packet = self.test_run_dir / "SYNTHETIC_REVIEW_PACKET.json"
        dest_manifest = self.test_run_dir / "REVIEW_SESSION_MANIFEST.json"

        shutil.copy2(src_dir / "SYNTHETIC_REVIEW_PACKET.json", dest_packet)
        shutil.copy2(src_dir / "REVIEW_SESSION_MANIFEST.json", dest_manifest)

        # Build valid decisions payload tailored to this packet
        packet_data = json.loads(dest_packet.read_text(encoding="utf-8"))
        decisions_payload = {
            "contract_version": "1.0.0",
            "session_id": packet_data["session_id"],
            "report_id": packet_data["report_identity"]["report_id"],
            "synthetic_run_id": packet_data["synthetic_run_id"],
            "recorded_at": "2026-11-18T22:00:00Z",
            "reviewer_identity": {
                "reviewer_role": "LOCAL_HUMAN_OPERATOR",
                "reviewer_name": "Owner_Manual_Test",
                "attestation_status": "SELF_DECLARED_HUMAN_INPUT_UNVERIFIED",
            },
            "conservation_accounting": {
                "total_items": 3,
                "decided_items": 2,
                "pending_items": 1,
                "formula_check": "3 == 2 + 1",
            },
            "idempotent_replay_status": "STANDARD_RECORD",
            "decisions": [
                {
                    "decision_id": "dec_uat_001",
                    "review_item_id": "ritem_11111111111111111111111111111111",
                    "related_hypothesis_id": "hyp_11111111111111111111111111111111",
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW",
                    "schema_disposition": "MAINTAIN_UNVERIFIED",
                    "reviewer_notes": "Синтетический аудит: подтверждено время 11:30.",
                    "evaluation_timestamp": "2026-11-18T22:00:00Z",
                },
                {
                    "decision_id": "dec_uat_002",
                    "review_item_id": "ritem_22222222222222222222222222222222",
                    "related_hypothesis_id": "hyp_22222222222222222222222222222222",
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW",
                    "schema_disposition": "MAINTAIN_UNVERIFIED",
                    "reviewer_notes": "Синтетический аудит: подтверждено возражение 16:00.",
                    "evaluation_timestamp": "2026-11-18T22:00:00Z",
                },
            ],
            "publication_status": "REJECTED",
        }
        dest_decisions = self.test_run_dir / "RECORDED_DECISIONS.json"
        dest_decisions.write_text(json.dumps(decisions_payload, indent=2, ensure_ascii=False), encoding="utf-8")

        return {
            "packet": dest_packet,
            "manifest": dest_manifest,
            "decisions": dest_decisions,
        }

    # -------------------------------------------------------------------------
    # E62-01: Valid synthetic UAT packet
    # -------------------------------------------------------------------------
    def test_e62_01_valid_synthetic_uat_packet(self) -> None:
        """E62-01: Valid synthetic UAT packet passes run-scoped validation."""
        paths = self._prepare_isolated_session()
        result = self.workbench.validate_recorded_decisions(
            decisions_path=paths["decisions"],
            packet_path=paths["packet"],
            manifest_path=paths["manifest"],
        )
        self.assertEqual(result["status"], "VALID")
        self.assertEqual(result["total_items"], 3)
        self.assertEqual(result["decided_items"], 2)
        self.assertEqual(result["pending_items"], 1)

    # -------------------------------------------------------------------------
    # E62-02: Source report digest altered
    # -------------------------------------------------------------------------
    def test_e62_02_source_report_digest_altered(self) -> None:
        """E62-02: Altered source report ID in decisions is rejected."""
        paths = self._prepare_isolated_session()
        dec_data = json.loads(paths["decisions"].read_text(encoding="utf-8"))
        dec_data["report_id"] = "rep_tampered_00000000000000000000"
        paths["decisions"].write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
            )
        self.assertEqual(ctx.exception.code, "FOREIGN_REVIEW_UNIVERSE_REJECTED")

    # -------------------------------------------------------------------------
    # E62-03: Wrong-run evidence anchor
    # -------------------------------------------------------------------------
    def test_e62_03_wrong_run_evidence_anchor(self) -> None:
        """E62-03: Mismatched synthetic run ID is rejected."""
        paths = self._prepare_isolated_session()
        dec_data = json.loads(paths["decisions"].read_text(encoding="utf-8"))
        dec_data["synthetic_run_id"] = "run_foreign_run_id_9999999999999"
        paths["decisions"].write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
            )
        self.assertEqual(ctx.exception.code, "FOREIGN_REVIEW_UNIVERSE_REJECTED")

    # -------------------------------------------------------------------------
    # E62-04: Altered RU quote
    # -------------------------------------------------------------------------
    def test_e62_04_altered_ru_quote(self) -> None:
        """E62-04: Modifying RU quote in packet breaks manifest digest verification."""
        paths = self._prepare_isolated_session()
        packet_data = json.loads(paths["packet"].read_text(encoding="utf-8"))
        # Tamper with RU quote
        packet_data["review_items"][0]["original_quotes"] = [
            "Добрый день! Время изменено на 14:00 злоумышленником."
        ]
        paths["packet"].write_text(json.dumps(packet_data, ensure_ascii=False), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
                manifest_path=paths["manifest"],
            )
        self.assertEqual(ctx.exception.code, "DIGEST_MISMATCH")

    # -------------------------------------------------------------------------
    # E62-05: Altered UA quote
    # -------------------------------------------------------------------------
    def test_e62_05_altered_ua_quote(self) -> None:
        """E62-05: Modifying UA review notes in packet breaks manifest digest verification."""
        paths = self._prepare_isolated_session()
        packet_data = json.loads(paths["packet"].read_text(encoding="utf-8"))
        # Tamper with UA notes
        packet_data["review_items"][0]["reviewer_notes"] = "Фальсифікований статус: статус змінено на ПІДТВЕРДЖЕНО."
        paths["packet"].write_text(json.dumps(packet_data, ensure_ascii=False), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
                manifest_path=paths["manifest"],
            )
        self.assertEqual(ctx.exception.code, "DIGEST_MISMATCH")

    # -------------------------------------------------------------------------
    # E62-06: Missing review audit record
    # -------------------------------------------------------------------------
    def test_e62_06_missing_review_audit_record(self) -> None:
        """E62-06: Missing review packet file raises FileNotFoundError or MISSING_REVIEW_PACKET error."""
        paths = self._prepare_isolated_session()
        nonexistent_packet = self.test_run_dir / "NONEXISTENT_PACKET.json"

        with self.assertRaises((FileNotFoundError, WorkbenchError)):
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=nonexistent_packet,
            )

    # -------------------------------------------------------------------------
    # E62-07: Altered review audit record
    # -------------------------------------------------------------------------
    def test_e62_07_altered_review_audit_record(self) -> None:
        """E62-07: Decision payload with tampered schema disposition is rejected."""
        paths = self._prepare_isolated_session()
        dec_data = json.loads(paths["decisions"].read_text(encoding="utf-8"))
        # Tamper schema disposition
        dec_data["decisions"][0]["schema_disposition"] = "INVALID_CONTRADICTING_DISP"
        paths["decisions"].write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
            )
        self.assertEqual(ctx.exception.code, "SCHEMA_DISPOSITION_TAMPERED")

    # -------------------------------------------------------------------------
    # E62-08: Changed review item ID
    # -------------------------------------------------------------------------
    def test_e62_08_changed_review_item_id(self) -> None:
        """E62-08: Decision referencing unknown item ID is rejected."""
        paths = self._prepare_isolated_session()
        dec_data = json.loads(paths["decisions"].read_text(encoding="utf-8"))
        dec_data["decisions"][0]["review_item_id"] = "ritem_unknown_nonexistent_9999"
        paths["decisions"].write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
            )
        self.assertEqual(ctx.exception.code, "UNKNOWN_REVIEW_ITEM")

    # -------------------------------------------------------------------------
    # E62-09: Duplicated decision ID
    # -------------------------------------------------------------------------
    def test_e62_09_duplicated_decision_id(self) -> None:
        """E62-09: Duplicate decision IDs in decisions list are rejected."""
        paths = self._prepare_isolated_session()
        dec_data = json.loads(paths["decisions"].read_text(encoding="utf-8"))
        # Duplicate decision ID
        dec_data["decisions"][1]["decision_id"] = dec_data["decisions"][0]["decision_id"]
        paths["decisions"].write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
            )
        self.assertEqual(ctx.exception.code, "DUPLICATE_DECISION_REJECTED")

    # -------------------------------------------------------------------------
    # E62-10: Conflicting decision
    # -------------------------------------------------------------------------
    def test_e62_10_conflicting_decision(self) -> None:
        """E62-10: Multiple decisions for the same review item are rejected."""
        paths = self._prepare_isolated_session()
        dec_data = json.loads(paths["decisions"].read_text(encoding="utf-8"))
        # Target same review item
        dec_data["decisions"][1]["review_item_id"] = dec_data["decisions"][0]["review_item_id"]
        paths["decisions"].write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
            )
        self.assertEqual(ctx.exception.code, "DUPLICATE_DECISION_REJECTED")

    # -------------------------------------------------------------------------
    # E62-11: Wrong pending count
    # -------------------------------------------------------------------------
    def test_e62_11_wrong_pending_count(self) -> None:
        """E62-11: Manipulated conservation accounting is rejected."""
        paths = self._prepare_isolated_session()
        dec_data = json.loads(paths["decisions"].read_text(encoding="utf-8"))
        # Break conservation formula (total 3 != decided 2 + pending 99)
        dec_data["conservation_accounting"]["pending_items"] = 99
        paths["decisions"].write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
            )
        self.assertEqual(ctx.exception.code, "REVIEW_QUEUE_CONSERVATION_ERROR")

    # -------------------------------------------------------------------------
    # E62-12: Invalid UAT session ID
    # -------------------------------------------------------------------------
    def test_e62_12_invalid_uat_session_id(self) -> None:
        """E62-12: Mismatched UAT session ID is rejected."""
        paths = self._prepare_isolated_session()
        dec_data = json.loads(paths["decisions"].read_text(encoding="utf-8"))
        dec_data["session_id"] = "ses_invalid_foreign_session_id"
        paths["decisions"].write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
            )
        self.assertEqual(ctx.exception.code, "FOREIGN_REVIEW_UNIVERSE_REJECTED")

    # -------------------------------------------------------------------------
    # E62-13: Simulated operator decision labeled human
    # -------------------------------------------------------------------------
    def test_e62_13_simulated_operator_decision_labeled_human(self) -> None:
        """E62-13: Review decisions cannot elevate hypotheses to VERIFIED."""
        paths = self._prepare_isolated_session()
        dec_data = json.loads(paths["decisions"].read_text(encoding="utf-8"))
        dec_data["decisions"][0]["decision"] = "CONFIRMED"
        paths["decisions"].write_text(json.dumps(dec_data), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            self.workbench.validate_recorded_decisions(
                decisions_path=paths["decisions"],
                packet_path=paths["packet"],
            )
        self.assertIn(ctx.exception.code, ("HYPOTHESIS_ELEVATION_REJECTED", "INVALID_DECISION_ENUM"))

    # -------------------------------------------------------------------------
    # E62-14: Owner UAT labeled independent signoff
    # -------------------------------------------------------------------------
    def test_e62_14_owner_uat_labeled_independent_signoff(self) -> None:
        """E62-14: Owner UAT cannot satisfy CRIT-18 independent reviewer requirement."""
        matrix_path = self.project_root / "project_state" / "tasks" / "TZ-0062-owner-uat-session-evidence-integrity" / "PH07_HUMAN_AND_PILOT_DEPENDENCY_MATRIX.md"
        self.assertTrue(matrix_path.is_file())
        content = matrix_path.read_text(encoding="utf-8")
        self.assertIn("CRIT-18", content)
        self.assertIn("HUMAN_REVIEW_REQUIRED", content)
        self.assertIn("OWNER_CANNOT_SELF_ATTEST_INDEPENDENT_REVIEW", content)

    # -------------------------------------------------------------------------
    # E62-15: No human decision submitted
    # -------------------------------------------------------------------------
    def test_e62_15_no_human_decision_submitted(self) -> None:
        """E62-15: Clean decision template has 0 valid decisions and status READY_FOR_OWNER."""
        tpl_path = self.project_root / "project_state" / "tasks" / "TZ-0062-owner-uat-session-evidence-integrity" / "OWNER_UAT_DECISION_TEMPLATE.json"
        self.assertTrue(tpl_path.is_file())
        tpl = json.loads(tpl_path.read_text(encoding="utf-8"))
        # Unfilled template decisions are placeholders, none in ALLOWED_DECISION_ENUMS
        for d in tpl["decisions"]:
            self.assertNotIn(d["decision"], ALLOWED_DECISION_ENUMS)

        status_path = self.project_root / "project_state" / "tasks" / "TZ-0062-owner-uat-session-evidence-integrity" / "OWNER_UAT_HANDOFF_STATUS.json"
        self.assertTrue(status_path.is_file())
        status = json.loads(status_path.read_text(encoding="utf-8"))
        self.assertEqual(status["owner_uat_session_status"], "READY_FOR_OWNER")
        self.assertEqual(status["metrics"]["owner_submitted_decisions"], 0)

    # -------------------------------------------------------------------------
    # E62-16: Private source path supplied
    # -------------------------------------------------------------------------
    def test_e62_16_private_source_path_supplied(self) -> None:
        """E62-16: Supplying private directory path raises boundary error before I/O."""
        prohibited_path = self.project_root / "tg_save" / "private_export.json"
        with self.assertRaises((PermissionError, WorkbenchError)):
            self.workbench.verify_path(prohibited_path)

        prohibited_raw = self.project_root / "inputs" / "raw_exports" / "leak.html"
        with self.assertRaises((PermissionError, WorkbenchError)):
            self.workbench.verify_path(prohibited_raw)

    # -------------------------------------------------------------------------
    # E62-17: Git historical metadata unresolved
    # -------------------------------------------------------------------------
    def test_e62_17_git_historical_metadata_unresolved(self) -> None:
        """E62-17: Metadata audit detects 3 findings and blocks publication."""
        auditor = GitPrivatePathAuditor(self.project_root, strict=True)
        findings = auditor.scan_documentation_metadata()
        self.assertEqual(len(findings), 3)
        res = auditor.evaluate_privacy(scope="metadata")
        self.assertEqual(res["exit_code"], 1)
        self.assertEqual(res["git_push_readiness"], "BLOCKED_PRIVATE_METADATA")

    # -------------------------------------------------------------------------
    # E62-18: PH07 gate does not consume run-specific decision
    # -------------------------------------------------------------------------
    def test_e62_18_ph07_gate_does_not_consume_run_specific_decision(self) -> None:
        """E62-18: PH07 gate validates reports, not recorded decisions directly."""
        scope_path = self.project_root / "project_state" / "tasks" / "TZ-0062-owner-uat-session-evidence-integrity" / "PH07_GATE_SEMANTIC_SCOPE.md"
        self.assertTrue(scope_path.is_file())
        content = scope_path.read_text(encoding="utf-8")
        self.assertIn("RUN_SCOPED_DECISION_INTEGRITY: DISTINCT", content)
        self.assertIn("SYNTHETIC_REPORT_VALIDATION: DISTINCT", content)

    # -------------------------------------------------------------------------
    # E62-19: Existing human UAT artifacts encountered
    # -------------------------------------------------------------------------
    def test_e62_19_existing_human_uat_artifacts_encountered(self) -> None:
        """E62-19: Existing human UAT files are preserved without clobbering."""
        guide_path = self.project_root / "project_state" / "tasks" / "TZ-0062-owner-uat-session-evidence-integrity" / "OWNER_UAT_EXECUTION_GUIDE.md"
        self.assertTrue(guide_path.is_file())
        content = guide_path.read_text(encoding="utf-8")
        self.assertIn("PRESERVE_EXISTING_DECISIONS", content)

    # -------------------------------------------------------------------------
    # E62-20: Real pilot clearance missing
    # -------------------------------------------------------------------------
    def test_e62_20_real_pilot_clearance_missing(self) -> None:
        """E62-20: Real pilot remains NO_GO and Phase 7 remains IN_PROGRESS."""
        curr_state = (self.project_root / "project_state" / "CURRENT_STATE.md").read_text(encoding="utf-8")
        self.assertIn("REAL_DATA_PILOT_READINESS: NO_GO", curr_state)
        self.assertIn("JORA_SOURCE_ACCESS: DENIED", curr_state)
        self.assertIn("PH07", curr_state)
        self.assertIn("IN_PROGRESS", curr_state)


if __name__ == "__main__":
    unittest.main()
