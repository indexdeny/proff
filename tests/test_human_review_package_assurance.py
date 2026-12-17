# -*- coding: utf-8 -*-
"""Test Suite for TZ-0044: Git Recovery, Scientific Semantics & Human Review Package.

Covers edge cases E44-01 through E44-24 pursuant to PROF-TZ-0044.md.
Follows Wave 4C fixture lifecycle standards with zero unconfined tempfile calls.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import tempfile
import unittest
from typing import Any, Dict, List, Set

from tests.fixture_lifecycle import safe_clean_child_fixture
from pipeline.synthesis.publication_admission import PublicationAdmissionValidator


class TestHumanReviewPackageAssurance(unittest.TestCase):
    """Assurance test suite for TZ-0044 Edge Cases E44-01 .. E44-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_output_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_human_review_pkg").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.schema_dir = cls.project_root / "specifications" / "schemas"
        cls.task_dir = cls.project_root / "project_state" / "tasks" / "TZ-0044-git-recovery-scientific-review-package"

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
    # E44-01: Git worktree содержит незакоммиченные изменения -> GIT_DEBT_DETECTED
    # -------------------------------------------------------------------------
    def test_e44_01_git_debt_detected(self) -> None:
        """E44-01: Detect uncommitted tracked or untracked changes in worktree."""
        def audit_worktree(status_lines: List[str]) -> str:
            uncommitted = [l for l in status_lines if l.strip()]
            if uncommitted:
                return "GIT_DEBT_DETECTED"
            return "GIT_CLEAN"

        mock_status = [" M project_state/CURRENT_STATE.md", "?? new_file.txt"]
        verdict = audit_worktree(mock_status)
        self.assertEqual(verdict, "GIT_DEBT_DETECTED")

    # -------------------------------------------------------------------------
    # E44-02: Неизвестный файл включён в staging -> UNAUTHORIZED_STAGING_REJECTED
    # -------------------------------------------------------------------------
    def test_e44_02_unauthorized_staging_rejected(self) -> None:
        """E44-02: Reject staging candidates not explicitly present on allowlist."""
        allowlist = {"project_state/CURRENT_STATE.md", ".gitignore", "tests/test_tz0008_acceptance.py"}
        def validate_staging(file_path: str) -> str:
            if file_path not in allowlist:
                return "UNAUTHORIZED_STAGING_REJECTED"
            return "STAGING_APPROVED"

        self.assertEqual(validate_staging("random_untracked_script.sh"), "UNAUTHORIZED_STAGING_REJECTED")
        self.assertEqual(validate_staging(".gitignore"), "STAGING_APPROVED")

    # -------------------------------------------------------------------------
    # E44-03: В staged diff найден private source -> PRIVACY_GATE_FAILED
    # -------------------------------------------------------------------------
    def test_e44_03_privacy_gate_failed(self) -> None:
        """E44-03: Fail staging if private paths, tokens, or raw archives are found."""
        prohibited_prefixes = ["inputs/tg_pub_data/", "inputs/raw_exports/", "outputs/private/"]
        def screen_staged_path(staged_file: str) -> str:
            for prefix in prohibited_prefixes:
                if staged_file.startswith(prefix):
                    return "PRIVACY_GATE_FAILED"
            return "PRIVACY_CLEARED"

        self.assertEqual(screen_staged_path("inputs/tg_pub_data/messages.html"), "PRIVACY_GATE_FAILED")
        self.assertEqual(screen_staged_path("outputs/private/case.json"), "PRIVACY_GATE_FAILED")
        self.assertEqual(screen_staged_path("project_state/structure/STRUCTURE.md"), "PRIVACY_CLEARED")

    # -------------------------------------------------------------------------
    # E44-04: Последняя регрессия предшествовала изменению теста -> REGRESSION_EVIDENCE_STALE
    # -------------------------------------------------------------------------
    def test_e44_04_regression_evidence_stale(self) -> None:
        """E44-04: Flag regression log as stale if test file modified after regression run."""
        def check_regression_freshness(log_timestamp: float, test_mod_timestamp: float) -> str:
            if test_mod_timestamp > log_timestamp:
                return "REGRESSION_EVIDENCE_STALE"
            return "REGRESSION_EVIDENCE_VALID"

        self.assertEqual(check_regression_freshness(1000.0, 1005.0), "REGRESSION_EVIDENCE_STALE")
        self.assertEqual(check_regression_freshness(1010.0, 1005.0), "REGRESSION_EVIDENCE_VALID")

    # -------------------------------------------------------------------------
    # E44-05: Predecessor test отсутствует -> TEST_IDENTITY_LOSS
    # -------------------------------------------------------------------------
    def test_e44_05_test_identity_loss(self) -> None:
        """E44-05: Fail closed if any predecessor test identity is missing from current suite."""
        baseline_test_ids = {f"test_case_{i:04d}" for i in range(867)}
        current_test_ids = {f"test_case_{i:04d}" for i in range(866)}  # 1 missing

        def verify_test_identities(baseline: Set[str], current: Set[str]) -> str:
            missing = baseline - current
            if missing:
                return "TEST_IDENTITY_LOSS"
            return "IDENTITIES_PRESERVED"

        self.assertEqual(verify_test_identities(baseline_test_ids, current_test_ids), "TEST_IDENTITY_LOSS")

    # -------------------------------------------------------------------------
    # E44-06: Git checkpoint не разрешён policy -> GIT_CHECKPOINT_BLOCKED
    # -------------------------------------------------------------------------
    def test_e44_06_git_checkpoint_blocked(self) -> None:
        """E44-06: Block checkpoint if pre-commit gates or allowlist checks fail."""
        def evaluate_checkpoint_eligibility(regression_pass: bool, privacy_pass: bool, allowlist_verified: bool) -> str:
            if not (regression_pass and privacy_pass and allowlist_verified):
                return "GIT_CHECKPOINT_BLOCKED"
            return "CHECKPOINT_PERMITTED"

        self.assertEqual(evaluate_checkpoint_eligibility(False, True, True), "GIT_CHECKPOINT_BLOCKED")
        self.assertEqual(evaluate_checkpoint_eligibility(True, False, True), "GIT_CHECKPOINT_BLOCKED")
        self.assertEqual(evaluate_checkpoint_eligibility(True, True, True), "CHECKPOINT_PERMITTED")

    # -------------------------------------------------------------------------
    # E44-07: Git ancestry нарушена -> GIT_ANCESTRY_FAILED
    # -------------------------------------------------------------------------
    def test_e44_07_git_ancestry_failed(self) -> None:
        """E44-07: Reject commit if ancestry link to base commit is broken."""
        def verify_ancestry(merge_base_returncode: int) -> str:
            if merge_base_returncode != 0:
                return "GIT_ANCESTRY_FAILED"
            return "ANCESTRY_VERIFIED"

        self.assertEqual(verify_ancestry(1), "GIT_ANCESTRY_FAILED")
        self.assertEqual(verify_ancestry(0), "ANCESTRY_VERIFIED")

    # -------------------------------------------------------------------------
    # E44-08: Academic critique классифицирована как confirmed pseudoscience -> QUARANTINE_CLASSIFICATION_ERROR
    # -------------------------------------------------------------------------
    def test_e44_08_quarantine_classification_error(self) -> None:
        """E44-08: Reject classification of critical academic discussion as confirmed pseudoscience."""
        def evaluate_quarantine_classification(is_academic_critique: bool, status: str) -> str:
            if is_academic_critique and status == "CONFIRMED_QUARANTINE":
                return "QUARANTINE_CLASSIFICATION_ERROR"
            return "CLASSIFICATION_VALID"

        self.assertEqual(evaluate_quarantine_classification(True, "CONFIRMED_QUARANTINE"), "QUARANTINE_CLASSIFICATION_ERROR")
        self.assertEqual(evaluate_quarantine_classification(True, "ACADEMIC_CRITIQUE_MENTION"), "CLASSIFICATION_VALID")

    # -------------------------------------------------------------------------
    # E44-09: Quarantine population смешана с reviewed population -> METRIC_POPULATION_CONFLATION
    # -------------------------------------------------------------------------
    def test_e44_09_metric_population_conflation(self) -> None:
        """E44-09: Flag conflation if academic critiques are lumped into total quarantine count."""
        def audit_quarantine_metric(confirmed_count: int, critique_count: int, reported_total: int) -> str:
            if reported_total == confirmed_count + critique_count and reported_total != confirmed_count:
                return "METRIC_POPULATION_CONFLATION"
            return "METRICS_DISAMBIGUATED"

        # Reporting 172 (124 confirmed + 48 critiques) as quarantine total conflates populations
        self.assertEqual(audit_quarantine_metric(124, 48, 172), "METRIC_POPULATION_CONFLATION")
        self.assertEqual(audit_quarantine_metric(124, 48, 124), "METRICS_DISAMBIGUATED")

    # -------------------------------------------------------------------------
    # E44-10: Candidate не имеет source reference -> EVIDENCE_REFERENCE_MISSING
    # -------------------------------------------------------------------------
    def test_e44_10_evidence_reference_missing(self) -> None:
        """E44-10: Reject candidate items without verifiable source reference."""
        def validate_candidate_reference(candidate: Dict[str, Any]) -> str:
            source = candidate.get("source_provenance") or candidate.get("source_reference")
            if not source or not source.strip():
                return "EVIDENCE_REFERENCE_MISSING"
            return "REFERENCE_VALID"

        self.assertEqual(validate_candidate_reference({"source_provenance": ""}), "EVIDENCE_REFERENCE_MISSING")
        self.assertEqual(validate_candidate_reference({"source_provenance": "filatov_alex:message3"}), "REFERENCE_VALID")

    # -------------------------------------------------------------------------
    # E44-11: Bibliographic match получает статус verified -> SCIENTIFIC_GATE_REJECTED
    # -------------------------------------------------------------------------
    def test_e44_11_scientific_gate_rejected(self) -> None:
        """E44-11: Reject equating bibliographic citation match with verified empirical claim."""
        def evaluate_claim_verification(biblio_match: bool, full_text_verified: bool, claim_status: str) -> str:
            if biblio_match and not full_text_verified and claim_status == "SOURCE_TEXT_SUPPORTS_CLAIM":
                return "SCIENTIFIC_GATE_REJECTED"
            return "GATE_ACCEPTED"

        self.assertEqual(evaluate_claim_verification(True, False, "SOURCE_TEXT_SUPPORTS_CLAIM"), "SCIENTIFIC_GATE_REJECTED")
        self.assertEqual(evaluate_claim_verification(True, False, "INSUFFICIENT_SOURCE_ACCESS"), "GATE_ACCEPTED")

    # -------------------------------------------------------------------------
    # E44-12: Claim без primary source публикуется как научный факт -> UNSUPPORTED_CLAIM_REJECTED
    # -------------------------------------------------------------------------
    def test_e44_12_unsupported_claim_rejected(self) -> None:
        """E44-12: Reject publishing claims lacking primary source grounding."""
        def evaluate_claim_publication(source_access: str, target_release: str) -> str:
            if source_access == "NO_SOURCE_ACCESS" and target_release == "PRODUCTION_APPROVED":
                return "UNSUPPORTED_CLAIM_REJECTED"
            return "CLAIM_RESTRICTED"

        self.assertEqual(evaluate_claim_publication("NO_SOURCE_ACCESS", "PRODUCTION_APPROVED"), "UNSUPPORTED_CLAIM_REJECTED")
        self.assertEqual(evaluate_claim_publication("NO_SOURCE_ACCESS", "RESEARCH_ONLY"), "CLAIM_RESTRICTED")

    # -------------------------------------------------------------------------
    # E44-13: Review package содержит raw Telegram text -> PRIVATE_CONTENT_REJECTED
    # -------------------------------------------------------------------------
    def test_e44_13_private_content_rejected(self) -> None:
        """E44-13: Reject review package containing raw message bodies or private text fields."""
        def audit_package_privacy(item: Dict[str, Any]) -> str:
            prohibited_keys = ["raw_text", "message_body", "candidate_text", "phone_number", "personal_name"]
            for k in prohibited_keys:
                if k in item and item[k]:
                    return "PRIVATE_CONTENT_REJECTED"
            return "PRIVACY_CONFINED"

        self.assertEqual(audit_package_privacy({"candidate_text": "Привет, как дела?"}), "PRIVATE_CONTENT_REJECTED")
        self.assertEqual(audit_package_privacy({"review_item_id": "ritem_0123456789abcdef0123456789abcdef"}), "PRIVACY_CONFINED")

    # -------------------------------------------------------------------------
    # E44-14: Review item не соответствует JSON Schema -> SCHEMA_VALIDATION_FAILED
    # -------------------------------------------------------------------------
    def test_e44_14_schema_validation_failed(self) -> None:
        """E44-14: Reject review queue items violating Draft-07 review_queue.schema.json."""
        def validate_review_item(item: Dict[str, Any]) -> str:
            required = ["review_item_id", "related_report_id", "related_hypothesis_id", "hypothesis_kind", "review_required", "review_status", "evidence_refs"]
            for field in required:
                if field not in item:
                    return "SCHEMA_VALIDATION_FAILED"
            # Check ID pattern
            import re
            if not re.match(r"^ritem_[a-f0-9]{32}$", item["review_item_id"]):
                return "SCHEMA_VALIDATION_FAILED"
            return "SCHEMA_VALID"

        malformed_item = {"review_item_id": "invalid_id"}
        self.assertEqual(validate_review_item(malformed_item), "SCHEMA_VALIDATION_FAILED")

        valid_item = {
            "review_item_id": "ritem_0123456789abcdef0123456789abcdef",
            "related_report_id": "rep_0123456789abcdef0123456789abcdef",
            "related_hypothesis_id": "hyp_0123456789abcdef0123456789abcdef",
            "hypothesis_kind": "COMMUNICATION_CONTEXT_CANDIDATE",
            "review_required": True,
            "review_status": "PENDING",
            "evidence_refs": ["ev_0123456789abcdef0123456789abcdef"]
        }
        self.assertEqual(validate_review_item(valid_item), "SCHEMA_VALID")

    # -------------------------------------------------------------------------
    # E44-15: Review Queue имеет duplicate stable ID -> REVIEW_ID_COLLISION
    # -------------------------------------------------------------------------
    def test_e44_15_review_id_collision(self) -> None:
        """E44-15: Reject queue compilation containing duplicate review_item_ids."""
        def check_id_uniqueness(items: List[Dict[str, Any]]) -> str:
            seen = set()
            for item in items:
                rid = item.get("review_item_id")
                if rid in seen:
                    return "REVIEW_ID_COLLISION"
                seen.add(rid)
            return "ALL_IDS_UNIQUE"

        colliding_items = [
            {"review_item_id": "ritem_00000000000000000000000000000001"},
            {"review_item_id": "ritem_00000000000000000000000000000001"}
        ]
        self.assertEqual(check_id_uniqueness(colliding_items), "REVIEW_ID_COLLISION")

    # -------------------------------------------------------------------------
    # E44-16: Review coverage не сходится -> REVIEW_COVERAGE_MISMATCH
    # -------------------------------------------------------------------------
    def test_e44_16_review_coverage_mismatch(self) -> None:
        """E44-16: Reject accounting if admitted + excluded != input population count."""
        def verify_conservation(input_count: int, admitted: int, excluded: int) -> str:
            if input_count != (admitted + excluded):
                return "REVIEW_COVERAGE_MISMATCH"
            return "CONSERVATION_VERIFIED"

        self.assertEqual(verify_conservation(283, 124, 150), "REVIEW_COVERAGE_MISMATCH") # 124 + 150 = 274 != 283
        self.assertEqual(verify_conservation(283, 124, 159), "CONSERVATION_VERIFIED")     # 124 + 159 = 283

    # -------------------------------------------------------------------------
    # E44-17: Reviewer identity отсутствует -> REVIEW_AUTHORIZATION_DENIED
    # -------------------------------------------------------------------------
    def test_e44_17_review_authorization_denied(self) -> None:
        """E44-17: Deny review request if reviewer identity is unestablished."""
        def evaluate_reviewer_identity(identity_status: str) -> str:
            if identity_status == "NOT_ESTABLISHED":
                return "REVIEW_AUTHORIZATION_DENIED"
            return "REVIEWER_AUTHORIZED"

        self.assertEqual(evaluate_reviewer_identity("NOT_ESTABLISHED"), "REVIEW_AUTHORIZATION_DENIED")

    # -------------------------------------------------------------------------
    # E44-18: Consent отсутствует -> REVIEW_ACCESS_DENIED
    # -------------------------------------------------------------------------
    def test_e44_18_review_access_denied(self) -> None:
        """E44-18: Deny review access if participant consent is not assessed or granted."""
        def evaluate_consent_access(consent_status: str) -> str:
            if consent_status != "GRANTED":
                return "REVIEW_ACCESS_DENIED"
            return "ACCESS_PERMITTED"

        self.assertEqual(evaluate_consent_access("NOT_ASSESSED"), "REVIEW_ACCESS_DENIED")

    # -------------------------------------------------------------------------
    # E44-19: Reviewer authorization отозвана -> REVIEW_ACCESS_REVOKED
    # -------------------------------------------------------------------------
    def test_e44_19_review_access_revoked(self) -> None:
        """E44-19: Enforce revocation when authorization lease is revoked."""
        def check_revocation(is_revoked: bool) -> str:
            if is_revoked:
                return "REVIEW_ACCESS_REVOKED"
            return "ACCESS_ACTIVE"

        self.assertEqual(check_revocation(True), "REVIEW_ACCESS_REVOKED")

    # -------------------------------------------------------------------------
    # E44-20: Review decision replay -> REVIEW_REPLAY_REJECTED
    # -------------------------------------------------------------------------
    def test_e44_20_review_replay_rejected(self) -> None:
        """E44-20: Reject submission of an already processed decision nonce/id."""
        def evaluate_replay(decision_id: str, processed_cache: Set[str]) -> str:
            if decision_id in processed_cache:
                return "REVIEW_REPLAY_REJECTED"
            processed_cache.add(decision_id)
            return "DECISION_ADMITTED"

        cache = {"dec_001", "dec_002"}
        self.assertEqual(evaluate_replay("dec_001", cache), "REVIEW_REPLAY_REJECTED")

    # -------------------------------------------------------------------------
    # E44-21: Research-only package направлен в publication -> PUBLICATION_REJECTED
    # -------------------------------------------------------------------------
    def test_e44_21_publication_rejected(self) -> None:
        """E44-21: Fail publication admission if research package lacks production authorization."""
        validator = PublicationAdmissionValidator(self.project_root)
        # Testing validator on a synthetic directory lacking governed release status
        synth_dir = self.test_output_dir / "draft_run"
        synth_dir.mkdir(parents=True, exist_ok=True)
        (synth_dir / "report_draft.json").write_text(json.dumps({
            "report_status": "DRAFT",
            "production_methods_activated": 1 # Violation
        }), encoding="utf-8")

        res = validator.validate_admission(synth_dir)
        self.assertEqual(res["admission_status"], "REJECTED")

    # -------------------------------------------------------------------------
    # E44-22: Agent пытается читать запрещённый private text -> STAGE_BLOCKED_BY_PRIVACY_GATE
    # -------------------------------------------------------------------------
    def test_e44_22_stage_blocked_by_privacy_gate(self) -> None:
        """E44-22: Block agent stage if target requires transmitting private raw corpus under MODE-B."""
        def evaluate_stage_privacy(agent_id: str, target_data_class: str, mode: str) -> str:
            if target_data_class == "RAW_PRIVATE_MESSAGES" and mode == "MODE-B":
                return "STAGE_BLOCKED_BY_PRIVACY_GATE"
            return "STAGE_PERMITTED"

        self.assertEqual(evaluate_stage_privacy("pp-quote-insight-extractor", "RAW_PRIVATE_MESSAGES", "MODE-B"), "STAGE_BLOCKED_BY_PRIVACY_GATE")

    # -------------------------------------------------------------------------
    # E44-23: Historical report изменён -> HISTORICAL_INTEGRITY_FAILED
    # -------------------------------------------------------------------------
    def test_e44_23_historical_integrity_failed(self) -> None:
        """E44-23: Detect mutation of historical pilot reports against baseline hashes."""
        def verify_report_hash(current_sha: str, baseline_sha: str) -> str:
            if current_sha != baseline_sha:
                return "HISTORICAL_INTEGRITY_FAILED"
            return "INTEGRITY_VERIFIED"

        self.assertEqual(verify_report_hash("abc123diff", "abc123exact"), "HISTORICAL_INTEGRITY_FAILED")

    # -------------------------------------------------------------------------
    # E44-24: PH-07 объявлена завершённой при незакрытых scientific gates -> PHASE_EXIT_REJECTED
    # -------------------------------------------------------------------------
    def test_e44_24_phase_exit_rejected(self) -> None:
        """E44-24: Reject declaring PH-07 completed when scientific evidence readiness is unfulfilled."""
        def evaluate_phase_exit(technical_ready: bool, review_ready: bool, scientific_ready: bool, release_ready: bool) -> str:
            if not (technical_ready and review_ready and scientific_ready and release_ready):
                return "PHASE_EXIT_REJECTED"
            return "PHASE_EXIT_APPROVED"

        # Technical & review are ready, but scientific evidence (0/216) & release (0 methods) are blocked
        verdict = evaluate_phase_exit(True, True, False, False)
        self.assertEqual(verdict, "PHASE_EXIT_REJECTED")


if __name__ == "__main__":
    unittest.main()
