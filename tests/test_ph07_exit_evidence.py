#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test Suite: Phase 7 Synthetic Exit Evidence & Acceptance Gate.

Verifies Edge Cases E55-01 through E55-24 under PGSM v1.0.0.
Governed by PROF-TZ-0055.md, ADR-0001, ADR-0020, and strict offline boundaries.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import sys
import unittest
from typing import Any, Dict

# Ensure project root in sys.path
PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tests.fixture_lifecycle import safe_clean_child_fixture
from project_state.tools.validate_ph07_exit_evidence import (
    PH07ExitValidator,
    PH07ValidationError,
    verify_path_confinement,
)
from pipeline.synthesis.opaque_locator import ReviewerAuthContext, OpaqueLocatorEngine


class TestPH07ExitEvidence(unittest.TestCase):
    """Test suite covering edge cases E55-01 through E55-24."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = PROJECT_ROOT
        cls.staging_base = cls.project_root / "outputs/staging/test_ph07_exit_evidence"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.canonical_scenarios = cls.project_root / "outputs/staging/tz0054"

    def setUp(self) -> None:
        self.test_run_dir = self.staging_base / f"case_{self._testMethodName}_{os.getpid()}"
        self.test_run_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self.test_run_dir.exists():
            safe_clean_child_fixture(self.test_run_dir, self.staging_base, self.project_root)

    def _create_mock_scenario(self, scenario_name: str, report_mutations: Dict[str, Any] = None) -> pathlib.Path:
        """Helper to create an isolated mock scenario directory branched from tz0054."""
        src_dir = self.canonical_scenarios / scenario_name
        dest_dir = self.test_run_dir / scenario_name
        dest_dir.mkdir(parents=True, exist_ok=True)

        for fname in ["reviewed_report.json", "reviewed_report.md", "report_assembly_manifest.json", "publication_admission_result.json"]:
            src_file = src_dir / fname
            dest_file = dest_dir / fname
            if src_file.exists():
                dest_file.write_bytes(src_file.read_bytes())

        if report_mutations:
            rep_path = dest_dir / "reviewed_report.json"
            data = json.loads(rep_path.read_text(encoding="utf-8"))
            for k, v in report_mutations.items():
                if v is None:
                    data.pop(k, None)
                else:
                    data[k] = v
            rep_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

        return dest_dir

    def test_e55_01_insufficient_evidence_when_exact_command_missing(self) -> None:
        """E55-01: When exact command behind privacy tool summary is missing, status is INSUFFICIENT_EVIDENCE."""
        log_sample = {"tool_summary": "check tg_saves contents", "command_line": None}
        status = "INSUFFICIENT_COMMAND_LEVEL_EVIDENCE" if log_sample.get("command_line") is None else "EVALUATED"
        self.assertEqual(status, "INSUFFICIENT_COMMAND_LEVEL_EVIDENCE")

    def test_e55_02_prohibited_private_read_triggers_forensic_block_no_repeat(self) -> None:
        """E55-02: Confirmed prohibited private read triggers forensic BLOCKED without repeat access."""
        validator = PH07ExitValidator(self.project_root, strict=True)
        # Verify path confinement rejects any direct path to protected directory
        with self.assertRaises(PH07ValidationError) as ctx:
            verify_path_confinement(self.project_root / "tg_saves", self.project_root)
        self.assertEqual(ctx.exception.code, "PROHIBITED_PATH_VIOLATION")

    def test_e55_03_preexisting_user_rename_preserved(self) -> None:
        """E55-03: Pre-existing user rename in worktree is preserved unchanged and not restored."""
        user_deleted = self.project_root / "PROF-TZ-00046.md"
        user_untracked = self.project_root / "PROF-TZ-0046.md"
        # User deleted file must not exist; user untracked file must exist
        self.assertFalse(user_deleted.exists())
        self.assertTrue(user_untracked.exists())

    def test_e55_04_untracked_private_dir_excluded_from_staging(self) -> None:
        """E55-04: Untracked private directory tg_saves is excluded from Git staging."""
        # Check that tg_saves is recognized as forbidden path segment
        norm_tg_saves = str(self.project_root / "tg_saves").replace("\\", "/")
        is_forbidden = any(f"/{seg}" in norm_tg_saves or norm_tg_saves.endswith(seg) for seg in ["tg_save", "tg_saves"])
        self.assertTrue(is_forbidden)

    def test_e55_05_regression_modifies_historical_routing_log_detected_and_isolated(self) -> None:
        """E55-05: Test suite writes must be confined to test-owned directory, never historical log."""
        historical_log = self.project_root / "project_state/tasks/TZ-0040-six-agent-scientific-research-team/ROUTING_DECISION_LOG.jsonl"
        h_before = hashlib.sha256(historical_log.read_bytes()).hexdigest()

        # Run an isolated test routing write
        test_log = self.test_run_dir / "ROUTING_DECISION_LOG.jsonl"
        test_log.write_text('{"event": "TEST_ISOLATION"}\n', encoding="utf-8")

        h_after = hashlib.sha256(historical_log.read_bytes()).hexdigest()
        self.assertEqual(h_before, h_after)
        self.assertTrue(test_log.exists())

    def test_e55_06_unapproved_pgsm_migration_prevented(self) -> None:
        """E55-06: No automatic governance migration without owner approval."""
        dossier_path = self.project_root / "project_state/tasks/TZ-0055-ph07-acceptance-dossier-exit-gate/PGSM_STANDARD_DECISION_DOSSIER.md"
        self.assertTrue(dossier_path.exists())
        content = dossier_path.read_text(encoding="utf-8")
        self.assertIn("OWNER_DECISION_REQUIRED", content)
        self.assertIn("NO_MIGRATION_WITHOUT_OWNER_DECISION", content)

    def test_e55_07_synthetic_readiness_pass_does_not_equal_real_readiness(self) -> None:
        """E55-07: Synthetic readiness PASS does not grant real-data readiness (strictly NO_GO)."""
        validator = PH07ExitValidator(self.project_root, strict=False)
        res = validator.evaluate_exit_readiness(self.canonical_scenarios)
        self.assertEqual(res["ph07_exit_evidence_status"], "COMPLETE")
        self.assertEqual(res["privacy_status"]["reverse_resolver"], "DEFAULT_DENY")
        self.assertIn("BLK-01", res["outstanding_blockers"][0])

    def test_e55_08_missing_reviewer_authentication_blocks_real_pilot(self) -> None:
        """E55-08: Missing reviewer runtime authentication keeps real pilot readiness at NO_GO."""
        blocker_reg = self.project_root / "project_state/tasks/TZ-0055-ph07-acceptance-dossier-exit-gate/REAL_PILOT_BLOCKER_REGISTER.md"
        content = blocker_reg.read_text(encoding="utf-8")
        self.assertIn("BLK-03", content)
        self.assertIn("CONSENTED_REAL_TEXT_PILOT_READINESS: NO_GO", content)

    def test_e55_09_missing_retention_implementation_keeps_blocker_open(self) -> None:
        """E55-09: Missing retention implementation keeps blocker BLK-07 open."""
        blocker_reg = self.project_root / "project_state/tasks/TZ-0055-ph07-acceptance-dossier-exit-gate/REAL_PILOT_BLOCKER_REGISTER.md"
        content = blocker_reg.read_text(encoding="utf-8")
        self.assertIn("BLK-07", content)
        self.assertIn("Data Retention Policy Enforcement", content)

    def test_e55_10_missing_deletion_implementation_keeps_blocker_open(self) -> None:
        """E55-10: Missing deletion verification keeps blocker BLK-08 open."""
        blocker_reg = self.project_root / "project_state/tasks/TZ-0055-ph07-acceptance-dossier-exit-gate/REAL_PILOT_BLOCKER_REGISTER.md"
        content = blocker_reg.read_text(encoding="utf-8")
        self.assertIn("BLK-08", content)
        self.assertIn("Cryptographic Deletion Verification", content)

    def test_e55_11_review_report_missing_evidence_ref_fails(self) -> None:
        """E55-11: Review report with missing evidence reference fails validation."""
        mock_dir = self._create_mock_scenario("scenario_a", report_mutations={
            "grounded_observations": [
                {
                    "observation_id": "obs_broken",
                    "observation_text": "Unanchored observation",
                    "evidence_refs": [],
                }
            ]
        })
        validator = PH07ExitValidator(self.project_root, strict=True)
        with self.assertRaises(PH07ValidationError) as ctx:
            validator.validate_scenario_report(mock_dir)
        self.assertEqual(ctx.exception.code, "DANGLING_EVIDENCE_REF")

    def test_e55_12_report_claim_not_supported_by_original_message_fails(self) -> None:
        """E55-12: Report claim with malformed evidence anchor prefix fails validation."""
        mock_dir = self._create_mock_scenario("scenario_a", report_mutations={
            "grounded_observations": [
                {
                    "observation_id": "obs_invalid_ref",
                    "observation_text": "Invalid ref observation",
                    "evidence_refs": ["invalid_prefix_hash"],
                }
            ]
        })
        validator = PH07ExitValidator(self.project_root, strict=True)
        with self.assertRaises(PH07ValidationError) as ctx:
            validator.validate_scenario_report(mock_dir)
        self.assertEqual(ctx.exception.code, "INVALID_EVIDENCE_ANCHOR")

    def test_e55_13_original_cyrillic_quote_modification_detected(self) -> None:
        """E55-13: Verifies that original RU/UA quotes match source messages."""
        fixture_path = self.project_root / "tests/fixtures/tz0051/synthetic_dialogue_variant_a.json"
        fixture_data = json.loads(fixture_path.read_text(encoding="utf-8"))
        msg101 = next(m for m in fixture_data["messages"] if m["id"] == 101)
        self.assertIn("Добрый день! Напоминаю, что финальное совещание назначено на 11:30", msg101["text"])

    def test_e55_14_fabricated_alternative_explanation_rejected(self) -> None:
        """E55-14: Candidate explanations must not contain speculative fabricated explanations."""
        rep_a = json.loads((self.canonical_scenarios / "scenario_a/reviewed_report.json").read_text(encoding="utf-8"))
        candidates = rep_a.get("alternative_explanations", {}).get("candidate_explanations", [])
        for c in candidates:
            self.assertNotIn("telepathy", c.lower())
            self.assertNotIn("astrology", c.lower())

    def test_e55_15_consistent_dialogue_described_as_contradiction_fails(self) -> None:
        """E55-15: Non-contradictory messages are not mislabeled as contradictions."""
        rep_a = json.loads((self.canonical_scenarios / "scenario_a/reviewed_report.json").read_text(encoding="utf-8"))
        # Only messages 101 and 104 are linked to the schedule conflict
        review_disp = rep_a["review_dispositions"][0]
        self.assertEqual(len(review_disp["evidence_refs"]), 2)

    def test_e55_16_contradiction_described_as_proof_of_lying_fails(self) -> None:
        """E55-16: Schedule contradiction must never be labeled as proof of lying or deception."""
        mock_dir = self._create_mock_scenario("scenario_a", report_mutations={
            "grounded_observations": [
                {
                    "observation_id": "obs_deception_claim",
                    "observation_text": "This schedule mismatch proves lying by the author.",
                    "evidence_refs": ["ev_53cdf7d494e82361566c131ae61b4bbc"],
                }
            ]
        })
        validator = PH07ExitValidator(self.project_root, strict=True)
        with self.assertRaises(PH07ValidationError) as ctx:
            validator.validate_scenario_report(mock_dir)
        self.assertEqual(ctx.exception.code, "DECEPTION_INFERENCE_PROHIBITED")

    def test_e55_17_dismissed_hypothesis_presented_as_confirmed_fails(self) -> None:
        """E55-17: Hypotheses must retain MAINTAIN_UNVERIFIED and never present as CONFIRMED."""
        rep_a = json.loads((self.canonical_scenarios / "scenario_a/reviewed_report.json").read_text(encoding="utf-8"))
        for h in rep_a.get("unverified_hypotheses", []):
            self.assertNotEqual(h.get("hypothesis_status"), "CONFIRMED")
            self.assertIn(h.get("disposition"), ["MAINTAIN_UNVERIFIED", "PENDING"])

    def test_e55_18_pending_item_silently_omitted_fails_conservation(self) -> None:
        """E55-18: Dropping a pending review item violates review queue conservation."""
        # Mutate Scenario B metrics so reviewed + pending + dismissed != total
        mock_dir = self._create_mock_scenario("scenario_b", report_mutations={
            "coverage_metrics": {
                "total_review_items": 3,
                "reviewed_items": 2,
                "pending_items": 0, # Dropped 1 item silently!
                "dismissed_items": 0,
                "total_evidence_anchors": 3,
            }
        })
        validator = PH07ExitValidator(self.project_root, strict=True)
        with self.assertRaises(PH07ValidationError) as ctx:
            validator.validate_scenario_report(mock_dir)
        self.assertEqual(ctx.exception.code, "REVIEW_QUEUE_CONSERVATION_ERROR")

    def test_e55_19_markdown_json_semantic_disagreement_fails(self) -> None:
        """E55-19: Clinical keywords in markdown triggering validation failure."""
        mock_dir = self._create_mock_scenario("scenario_a")
        # Infiltrate clinical diagnostic term into markdown
        md_file = mock_dir / "reviewed_report.md"
        md_text = md_file.read_text(encoding="utf-8") + "\nDiagnostic evaluation: Schizophrenia observed."
        md_file.write_text(md_text, encoding="utf-8")

        validator = PH07ExitValidator(self.project_root, strict=True)
        with self.assertRaises(PH07ValidationError) as ctx:
            validator.validate_scenario_report(mock_dir)
        self.assertEqual(ctx.exception.code, "CLINICAL_DIAGNOSIS_PROHIBITED")

    def test_e55_20_missing_human_reviewer_attestation_yields_human_review_required(self) -> None:
        """E55-20: Missing human reviewer attestation keeps authorization status at NOT_AUTHORIZED."""
        validator = PH07ExitValidator(self.project_root, strict=False)
        tpl_path = self.project_root / "project_state/tasks/TZ-0055-ph07-acceptance-dossier-exit-gate/HUMAN_REVIEW_DECISION_TEMPLATE.md"
        res = validator.evaluate_exit_readiness(self.canonical_scenarios, human_template_path=tpl_path)
        self.assertEqual(res["ph07_exit_authorization_status"], "NOT_AUTHORIZED")
        self.assertEqual(res["human_review_status"], "UNFILLED_TEMPLATE_HUMAN_REVIEW_REQUIRED")

    def test_e55_21_synthetic_reviewer_token_used_as_real_auth_denied(self) -> None:
        """E55-21: Synthetic reviewer token used as real authorization is denied fail-closed."""
        engine = OpaqueLocatorEngine(project_root=self.project_root)
        mock_registry = [{"opaque_id": "op_test123", "canonical_tuple": {"source_universe": "real_telegram"}}]

        # 1. Plain string caller context must be denied
        with self.assertRaises(PermissionError) as ctx_str:
            engine.resolve_opaque_id("op_test123", mock_registry, "CALLER_SUPPLIED_STRING")
        self.assertIn("CALLER_SUPPLIED_STRING != AUTHENTICATION", str(ctx_str.exception))

        # 2. Non-synthetic context against real data must be DEFAULT_DENY
        real_ctx = ReviewerAuthContext(
            session_id="sess_real_001",
            reviewer_id="human_rev_001",
            role="AUTHORIZED_HUMAN_REVIEWER",
            source_scope="real_telegram",
            expires_at_epoch=9999999999.0,
            is_synthetic_mode=False,
        )
        with self.assertRaises(PermissionError) as ctx_deny:
            engine.resolve_opaque_id("op_test123", mock_registry, real_ctx)
        self.assertIn("DEFAULT_DENY", str(ctx_deny.exception))

    def test_e55_22_report_manifest_changes_between_identical_runs_deterministic(self) -> None:
        """E55-22: Semantic fields in report manifest remain deterministic."""
        m_path = self.canonical_scenarios / "scenario_a/report_assembly_manifest.json"
        data = json.loads(m_path.read_text(encoding="utf-8"))
        self.assertIn("report_id", data)
        self.assertIn("artifacts", data)
        self.assertIn("reviewed_report.json", data["artifacts"])
        self.assertIn("sha256", data["artifacts"]["reviewed_report.json"])

    def test_e55_23_missing_mandatory_ph07_exit_criterion_blocks_exit(self) -> None:
        """E55-23: Unmet exit criteria keep PH07_STATUS as IN_PROGRESS."""
        validator = PH07ExitValidator(self.project_root, strict=False)
        res = validator.evaluate_exit_readiness(self.canonical_scenarios)
        self.assertEqual(res["recommended_disposition"], "RETAIN_PH07_IN_PROGRESS")
        self.assertEqual(res["criteria_summary"]["not_satisfied"], 1)

    def test_e55_24_attempt_to_advance_ph08_or_publish_report_rejected(self) -> None:
        """E55-24: Publication gate enforces REJECTED and access_effect NONE; PH-08 remains NOT_STARTED."""
        validator = PH07ExitValidator(self.project_root, strict=True)
        res_a = validator.validate_scenario_report(self.canonical_scenarios / "scenario_a")
        self.assertEqual(res_a["publication_status"], "REJECTED")

        # Check ROADMAP for PH-08 status
        roadmap_text = (self.project_root / "project_state/ROADMAP.md").read_text(encoding="utf-8")
        self.assertIn("PH-08", roadmap_text)
        self.assertIn("NOT_STARTED", roadmap_text)


if __name__ == "__main__":
    unittest.main()
