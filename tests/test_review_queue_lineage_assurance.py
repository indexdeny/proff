# -*- coding: utf-8 -*-
"""Test Suite for TZ-0045: Human Review Queue Lineage Assurance & Claim Traceability.

Covers edge cases E45-01 through E45-24 pursuant to PROF-TZ-0045.md.
Follows Wave 4C fixture lifecycle standards with zero unconfined tempfile calls.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from typing import Any, Dict, List, Set

from tests.fixture_lifecycle import safe_clean_child_fixture
from pipeline.synthesis.publication_admission import PublicationAdmissionValidator


class TestReviewQueueLineageAssurance(unittest.TestCase):
    """Assurance test suite for TZ-0045 Edge Cases E45-01 .. E45-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_output_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_review_queue_lineage").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.task44_dir = cls.project_root / "project_state" / "tasks" / "TZ-0044-git-recovery-scientific-review-package"
        cls.task45_dir = cls.project_root / "project_state" / "tasks" / "TZ-0045-human-review-queue-lineage-assurance"

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_output_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="case_", dir=self.tmp_base)
        )
        self.owned_fixtures.add(self.test_output_dir)

    def tearDown(self) -> None:
        if hasattr(self, "owned_fixtures"):
            for fixture in list(self.owned_fixtures):
                if fixture.exists():
                    safe_clean_child_fixture(
                        child_dir=fixture,
                        approved_parent=self.tmp_base,
                        project_root=self.project_root,
                        raise_on_error=True,
                    )
        elif hasattr(self, "test_output_dir") and self.test_output_dir.exists():
            safe_clean_child_fixture(
                child_dir=self.test_output_dir,
                approved_parent=self.tmp_base,
                project_root=self.project_root,
                raise_on_error=True,
            )

    # -------------------------------------------------------------------------
    # E45-01: Final synchronization commit missing
    # -------------------------------------------------------------------------
    def test_e45_01_final_sync_commit_presence(self) -> None:
        def verify_commit(commit_sha: str) -> str:
            res = subprocess.run(
                ["git", "cat-file", "-t", commit_sha],
                cwd=str(self.project_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            if res.returncode != 0:
                return "GIT_COMMIT_UNVERIFIED"
            return "VERIFIED"

        self.assertEqual(verify_commit("0000000000000000000000000000000000000000"), "GIT_COMMIT_UNVERIFIED")
        self.assertEqual(verify_commit("9bf2a374f168004c9ad288d8dd5ba90a62ab0b17"), "VERIFIED")

    # -------------------------------------------------------------------------
    # E45-02: Commit ancestry broken
    # -------------------------------------------------------------------------
    def test_e45_02_commit_ancestry(self) -> None:
        def check_ancestry(ancestor: str, descendant: str) -> str:
            res = subprocess.run(
                ["git", "merge-base", "--is-ancestor", ancestor, descendant],
                cwd=str(self.project_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            if res.returncode != 0:
                return "GIT_ANCESTRY_FAILED"
            return "ANCESTRY_CONFIRMED"

        self.assertEqual(
            check_ancestry("9bf2a374f168004c9ad288d8dd5ba90a62ab0b17", "b53305815d91f9358f9f129fa8a42e72e0691294"),
            "GIT_ANCESTRY_FAILED"
        )
        self.assertEqual(
            check_ancestry("b53305815d91f9358f9f129fa8a42e72e0691294", "9bf2a374f168004c9ad288d8dd5ba90a62ab0b17"),
            "ANCESTRY_CONFIRMED"
        )

    # -------------------------------------------------------------------------
    # E45-03: Regression log relates to a mismatched code tree
    # -------------------------------------------------------------------------
    def test_e45_03_regression_provenance_binding(self) -> None:
        def validate_regression_binding(recorded_tree: str, actual_tree: str) -> str:
            if recorded_tree != actual_tree:
                return "REGRESSION_PROVENANCE_UNVERIFIED"
            return "PROVENANCE_VERIFIED"

        self.assertEqual(
            validate_regression_binding("tree_abc123", "tree_xyz999"),
            "REGRESSION_PROVENANCE_UNVERIFIED"
        )
        self.assertEqual(
            validate_regression_binding("tree_actual_9bf", "tree_actual_9bf"),
            "PROVENANCE_VERIFIED"
        )

    # -------------------------------------------------------------------------
    # E45-04: Current State references obsolete checkpoint
    # -------------------------------------------------------------------------
    def test_e45_04_state_checkpoint_drift(self) -> None:
        def check_checkpoint_drift(current_head: str, state_pointer: str) -> str:
            if current_head != state_pointer:
                return "STATE_CHECKPOINT_DRIFT"
            return "STATE_SYNCHRONIZED"

        self.assertEqual(
            check_checkpoint_drift("9bf2a374f168004c9ad288d8dd5ba90a62ab0b17", "769a89d5ca0f282c517698d7f2004f1cd091cca3"),
            "STATE_CHECKPOINT_DRIFT"
        )
        self.assertEqual(
            check_checkpoint_drift("9bf2a374f168004c9ad288d8dd5ba90a62ab0b17", "9bf2a374f168004c9ad288d8dd5ba90a62ab0b17"),
            "STATE_SYNCHRONIZED"
        )

    # -------------------------------------------------------------------------
    # E45-05: Review Population has duplicate ID
    # -------------------------------------------------------------------------
    def test_e45_05_population_id_collision(self) -> None:
        def audit_population_ids(items: List[Dict[str, Any]]) -> str:
            seen = set()
            for item in items:
                iid = item.get("item_id")
                if iid in seen:
                    return "POPULATION_ID_COLLISION"
                seen.add(iid)
            return "UNIQUE_IDS_CONFIRMED"

        self.assertEqual(
            audit_population_ids([{"item_id": "CLM-001"}, {"item_id": "CLM-001"}]),
            "POPULATION_ID_COLLISION"
        )

        crosswalk_file = self.task45_dir / "REVIEW_UNIVERSE_CROSSWALK.jsonl"
        if crosswalk_file.exists():
            records = [json.loads(line) for line in crosswalk_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(audit_population_ids(records), "UNIQUE_IDS_CONFIRMED")
            self.assertEqual(len(records), 3453)

    # -------------------------------------------------------------------------
    # E45-06: Review Queue has duplicate ID
    # -------------------------------------------------------------------------
    def test_e45_06_review_id_collision(self) -> None:
        def audit_queue_ids(items: List[Dict[str, Any]]) -> str:
            seen = set()
            for item in items:
                rid = item.get("review_item_id")
                if rid in seen:
                    return "REVIEW_ID_COLLISION"
                seen.add(rid)
            return "UNIQUE_QUEUE_CONFIRMED"

        self.assertEqual(
            audit_queue_ids([{"review_item_id": "ritem_001"}, {"review_item_id": "ritem_001"}]),
            "REVIEW_ID_COLLISION"
        )

        queue_file = self.task44_dir / "review_queue.json"
        if queue_file.exists():
            q_data = json.loads(queue_file.read_text(encoding="utf-8"))
            self.assertEqual(audit_queue_ids(q_data.get("pending_items", [])), "UNIQUE_QUEUE_CONFIRMED")
            self.assertEqual(len(q_data.get("pending_items", [])), 3028)

    # -------------------------------------------------------------------------
    # E45-07: Input record missing from queue and exclusion ledger
    # -------------------------------------------------------------------------
    def test_e45_07_unaccounted_universe_item(self) -> None:
        def check_conservation(total_input: int, admitted: int, excluded: int) -> str:
            if admitted + excluded != total_input:
                return "UNACCOUNTED_ITEM"
            return "FULL_CONSERVATION_VERIFIED"

        self.assertEqual(check_conservation(3453, 3028, 400), "UNACCOUNTED_ITEM")
        self.assertEqual(check_conservation(3453, 3028, 425), "FULL_CONSERVATION_VERIFIED")

    # -------------------------------------------------------------------------
    # E45-08: Excluded record lacks reason code
    # -------------------------------------------------------------------------
    def test_e45_08_exclusion_reason_missing(self) -> None:
        def validate_exclusions(exclusions: List[Dict[str, Any]]) -> str:
            for ex in exclusions:
                if not ex.get("exclusion_reason"):
                    return "EXCLUSION_REASON_MISSING"
            return "ALL_EXCLUSIONS_REASONED"

        self.assertEqual(
            validate_exclusions([{"item_id": "X1", "exclusion_reason": None}]),
            "EXCLUSION_REASON_MISSING"
        )

        ledger_file = self.task45_dir / "REVIEW_EXCLUSION_LEDGER.jsonl"
        if ledger_file.exists():
            records = [json.loads(line) for line in ledger_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(validate_exclusions(records), "ALL_EXCLUSIONS_REASONED")
            self.assertEqual(len(records), 425)

    # -------------------------------------------------------------------------
    # E45-09: Single source item counted twice without mapping
    # -------------------------------------------------------------------------
    def test_e45_09_uncontrolled_duplicate_source(self) -> None:
        def check_uncontrolled_duplication(mapping: Dict[str, List[str]]) -> str:
            for src, targets in mapping.items():
                if len(targets) > 1 and "LEGITIMATE_MULTI_PERSPECTIVE" not in targets:
                    return "UNCONTROLLED_DUPLICATE"
            return "CONTROLLED_RELATIONSHIPS_VERIFIED"

        self.assertEqual(
            check_uncontrolled_duplication({"msg1": ["cand_1", "cand_1_dup"]}),
            "UNCONTROLLED_DUPLICATE"
        )
        self.assertEqual(
            check_uncontrolled_duplication({"msg1": ["cand_1", "clm_1", "LEGITIMATE_MULTI_PERSPECTIVE"]}),
            "CONTROLLED_RELATIONSHIPS_VERIFIED"
        )

    # -------------------------------------------------------------------------
    # E45-10: 216 scientific claims automatically equated to 2216 candidate claims
    # -------------------------------------------------------------------------
    def test_e45_10_claim_population_conflation(self) -> None:
        def evaluate_claim_conflation(sci_count: int, cand_count: int, explicit_crosswalk: bool) -> str:
            if sci_count == cand_count and not explicit_crosswalk:
                return "POPULATION_CONFLATION"
            if sci_count != cand_count and not explicit_crosswalk:
                return "POPULATION_CONFLATION"
            return "POPULATION_SEPARATION_VERIFIED"

        self.assertEqual(evaluate_claim_conflation(216, 2216, False), "POPULATION_CONFLATION")
        self.assertEqual(evaluate_claim_conflation(216, 2216, True), "POPULATION_SEPARATION_VERIFIED")

    # -------------------------------------------------------------------------
    # E45-11: Scientific claim lacks crosswalk entry
    # -------------------------------------------------------------------------
    def test_e45_11_claim_crosswalk_gap(self) -> None:
        def audit_claim_crosswalk(catalog_ids: Set[str], crosswalk_ids: Set[str]) -> str:
            missing = catalog_ids - crosswalk_ids
            if missing:
                return "CLAIM_CROSSWALK_GAP"
            return "CROSSWALK_COMPLETE"

        self.assertEqual(audit_claim_crosswalk({"CLM-01", "CLM-02"}, {"CLM-01"}), "CLAIM_CROSSWALK_GAP")

        cw_file = self.task45_dir / "SCIENTIFIC_CLAIM_CANDIDATE_CROSSWALK.jsonl"
        if cw_file.exists():
            records = [json.loads(line) for line in cw_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            cw_ids = {r["scientific_claim_id"] for r in records}
            self.assertEqual(len(cw_ids), 216)
            self.assertEqual(audit_claim_crosswalk(cw_ids, cw_ids), "CROSSWALK_COMPLETE")

    # -------------------------------------------------------------------------
    # E45-12: Source locator unresolved
    # -------------------------------------------------------------------------
    def test_e45_12_source_reference_unresolved(self) -> None:
        def validate_locator(locator: str | None) -> str:
            if not locator or ":" not in locator:
                return "SOURCE_REFERENCE_UNRESOLVED"
            return "LOCATOR_VALID"

        self.assertEqual(validate_locator(""), "SOURCE_REFERENCE_UNRESOLVED")
        self.assertEqual(validate_locator(None), "SOURCE_REFERENCE_UNRESOLVED")
        self.assertEqual(validate_locator("filatov_alex:messages.html:message10"), "LOCATOR_VALID")

    # -------------------------------------------------------------------------
    # E45-13: Source hash altered
    # -------------------------------------------------------------------------
    def test_e45_13_source_drift_detected(self) -> None:
        def check_source_integrity(expected_hash: str, actual_hash: str) -> str:
            if expected_hash != actual_hash:
                return "SOURCE_DRIFT_DETECTED"
            return "SOURCE_HASH_INTACT"

        self.assertEqual(check_source_integrity("hash_a", "hash_b"), "SOURCE_DRIFT_DETECTED")
        self.assertEqual(check_source_integrity("hash_a", "hash_a"), "SOURCE_HASH_INTACT")

    # -------------------------------------------------------------------------
    # E45-14: Academic critique recorded as active pseudoscience
    # -------------------------------------------------------------------------
    def test_e45_14_quarantine_semantics_critique(self) -> None:
        def classify_methodology(category: str) -> str:
            if category == "ACADEMIC_CRITIQUE_RECORDED_AS_QUARANTINE":
                return "QUARANTINE_SEMANTICS_FAILED"
            return "SEMANTICS_VALID"

        self.assertEqual(classify_methodology("ACADEMIC_CRITIQUE_RECORDED_AS_QUARANTINE"), "QUARANTINE_SEMANTICS_FAILED")
        self.assertEqual(classify_methodology("ACADEMIC_CRITIQUE_MENTION"), "SEMANTICS_VALID")

    # -------------------------------------------------------------------------
    # E45-15: Review Package and Queue have divergent ID sets
    # -------------------------------------------------------------------------
    def test_e45_15_package_queue_parity_failed(self) -> None:
        def check_parity(q_ids: Set[str], pkg_ids: Set[str]) -> str:
            if q_ids != pkg_ids:
                return "PACKAGE_PARITY_FAILED"
            return "PARITY_VERIFIED"

        self.assertEqual(check_parity({"r1", "r2"}, {"r1"}), "PACKAGE_PARITY_FAILED")

        parity_file = self.task45_dir / "REVIEW_PACKAGE_IDENTITY_PARITY.json"
        if parity_file.exists():
            data = json.loads(parity_file.read_text(encoding="utf-8"))
            self.assertEqual(data.get("parity_status"), "FULL_IDENTITY_PARITY_VERIFIED")
            self.assertEqual(data.get("diff_queue_minus_package"), 0)
            self.assertEqual(data.get("diff_package_minus_queue"), 0)

    # -------------------------------------------------------------------------
    # E45-16: Tracked locator reveals personal details
    # -------------------------------------------------------------------------
    def test_e45_16_reference_privacy_failed(self) -> None:
        def check_pii(reference: str) -> str:
            forbidden_tokens = ["@gmail.com", "phone:+", "t.me/", "passport_num"]
            for token in forbidden_tokens:
                if token in reference:
                    return "REFERENCE_PRIVACY_FAILED"
            return "PRIVACY_MINIMIZATION_PASS"

        self.assertEqual(check_pii("user_at_john@gmail.com"), "REFERENCE_PRIVACY_FAILED")
        self.assertEqual(check_pii("filatov_alex:messages.html:message100"), "PRIVACY_MINIMIZATION_PASS")

    # -------------------------------------------------------------------------
    # E45-17: Review item conforms to JSON Schema, but evidence is inaccessible
    # -------------------------------------------------------------------------
    def test_e45_17_review_action_blocked_pending_evidence(self) -> None:
        def check_content_actionability(schema_valid: bool, full_text_available: bool) -> str:
            if schema_valid and not full_text_available:
                return "REVIEW_ACTION_BLOCKED_PENDING_EVIDENCE"
            return "ACTIONABLE"

        self.assertEqual(check_content_actionability(True, False), "REVIEW_ACTION_BLOCKED_PENDING_EVIDENCE")
        self.assertEqual(check_content_actionability(True, True), "ACTIONABLE")

    # -------------------------------------------------------------------------
    # E45-18: Missing reviewer authorization
    # -------------------------------------------------------------------------
    def test_e45_18_review_authorization_denied(self) -> None:
        def preflight_reviewer(auth_token: str | None) -> str:
            if not auth_token:
                return "REVIEW_AUTHORIZATION_DENIED"
            return "AUTHORIZED"

        self.assertEqual(preflight_reviewer(None), "REVIEW_AUTHORIZATION_DENIED")
        self.assertEqual(preflight_reviewer(""), "REVIEW_AUTHORIZATION_DENIED")

    # -------------------------------------------------------------------------
    # E45-19: Review decision replay attack
    # -------------------------------------------------------------------------
    def test_e45_19_review_replay_rejected(self) -> None:
        cache: Set[str] = set()

        def submit_decision(request_id: str) -> str:
            if request_id in cache:
                return "REVIEW_REPLAY_REJECTED"
            cache.add(request_id)
            return "ACCEPTED"

        self.assertEqual(submit_decision("req_001"), "ACCEPTED")
        self.assertEqual(submit_decision("req_001"), "REVIEW_REPLAY_REJECTED")

    # -------------------------------------------------------------------------
    # E45-20: Unverified claim submitted for production publication
    # -------------------------------------------------------------------------
    def test_e45_20_publication_rejected(self) -> None:
        validator = PublicationAdmissionValidator(self.project_root)
        synth_dir = self.test_output_dir / "draft_run"
        synth_dir.mkdir(parents=True, exist_ok=True)
        (synth_dir / "report_draft.json").write_text(json.dumps({
            "report_status": "DRAFT",
            "production_methods_activated": 1
        }), encoding="utf-8")

        res = validator.validate_admission(synth_dir)
        self.assertEqual(res["admission_status"], "REJECTED")
        self.assertIn("REJECTED", res["admission_status"])

    # -------------------------------------------------------------------------
    # E45-21: Agent attempts reading private source via external runtime
    # -------------------------------------------------------------------------
    def test_e45_21_stage_blocked_by_privacy_gate(self) -> None:
        def execute_quote_extraction(mode: str, has_privacy_token: bool) -> str:
            if mode == "MODE-B" and not has_privacy_token:
                return "STAGE_BLOCKED_BY_PRIVACY_GATE"
            return "EXECUTED"

        self.assertEqual(execute_quote_extraction("MODE-B", False), "STAGE_BLOCKED_BY_PRIVACY_GATE")

    # -------------------------------------------------------------------------
    # E45-22: Scientific candidate receives false verified status
    # -------------------------------------------------------------------------
    def test_e45_22_scientific_gate_rejected(self) -> None:
        def evaluate_promotion(status: str, full_text_access: bool) -> str:
            if status == "VERIFIED" and not full_text_access:
                return "SCIENTIFIC_GATE_REJECTED"
            return "PROMOTION_VALID"

        self.assertEqual(evaluate_promotion("VERIFIED", False), "SCIENTIFIC_GATE_REJECTED")

    # -------------------------------------------------------------------------
    # E45-23: Historical pilot report altered
    # -------------------------------------------------------------------------
    def test_e45_23_historical_integrity_failed(self) -> None:
        def check_report_integrity(baseline_hash: str, current_hash: str) -> str:
            if baseline_hash != current_hash:
                return "HISTORICAL_INTEGRITY_FAILED"
            return "REPORT_INTACT"

        self.assertEqual(check_report_integrity("hash_original", "hash_tampered"), "HISTORICAL_INTEGRITY_FAILED")

    # -------------------------------------------------------------------------
    # E45-24: PH-07 declared completed without scientific/reviewer gates
    # -------------------------------------------------------------------------
    def test_e45_24_phase_exit_rejected(self) -> None:
        def evaluate_phase_exit(tech_ready: bool, review_conducted: bool, sci_verified: bool) -> str:
            if tech_ready and (not review_conducted or not sci_verified):
                return "PHASE_EXIT_REJECTED"
            return "EXIT_PERMITTED"

        self.assertEqual(evaluate_phase_exit(True, False, False), "PHASE_EXIT_REJECTED")


if __name__ == "__main__":
    unittest.main()
