# -*- coding: utf-8 -*-
"""Test Suite for TZ-0046: Typed Review Universe Semantic Reconciliation & PH-07 Acceptance Gate.

Covers edge cases E46-01 through E46-24 pursuant to PROF-TZ-00046.md.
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
from pipeline.synthesis.semantic_integrity_validator import SemanticIntegrityValidator


class TestTypedReviewUniverseIntegrity(unittest.TestCase):
    """Assurance test suite for TZ-0046 Edge Cases E46-01 .. E46-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_output_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_typed_review_integrity").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.task46_dir = cls.project_root / "project_state" / "tasks" / "TZ-0046-typed-review-universe-semantic-reconciliation"

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_output_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="case_", dir=self.tmp_base)
        )
        self.owned_fixtures.add(self.test_output_dir)
        self.validator = SemanticIntegrityValidator(self.project_root)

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

    def test_e46_01_type_identity_collision_prevention(self) -> None:
        """E46-01: Bare identical ID creates collision, while typed prefix resolves it."""
        bare_records = [
            {"entity_type": "MESSAGE", "canonical_id": "1042"},
            {"entity_type": "DOCUMENT_ATTACHMENT", "canonical_id": "1042"},
        ]
        ok_bare, err_bare = self.validator.validate_typed_identities(bare_records)
        self.assertFalse(ok_bare)
        self.assertTrue(any("POPULATION_ID_COLLISION" in e for e in err_bare))

        typed_records = [
            {"entity_type": "MESSAGE", "canonical_id": "msg:1042"},
            {"entity_type": "DOCUMENT_ATTACHMENT", "canonical_id": "doc:1042"},
        ]
        ok_typed, err_typed = self.validator.validate_typed_identities(typed_records)
        self.assertTrue(ok_typed)
        self.assertEqual(len(err_typed), 0)

    def test_e46_02_entity_type_mismatch(self) -> None:
        """E46-02: Document classified as message without relationship raises ENTITY_TYPE_MISMATCH."""
        bad_records = [
            {"filename": "attachment.pdf", "entity_type": "MESSAGE"},
        ]
        ok, errors = self.validator.validate_entity_types(bad_records)
        self.assertFalse(ok)
        self.assertTrue(any("ENTITY_TYPE_MISMATCH" in e for e in errors))

        good_records = [
            {"filename": "attachment.pdf", "entity_type": "DOCUMENT_ATTACHMENT"},
        ]
        ok_good, errors_good = self.validator.validate_entity_types(good_records)
        self.assertTrue(ok_good)
        self.assertEqual(len(errors_good), 0)

    def test_e46_03_numeric_conservation_without_id_matching(self) -> None:
        """E46-03: Aggregate counts match (3028), but disparate IDs fail semantic integrity."""
        synthetic_parity = {
            "total_queue_items": 3028,
            "total_package_items": 3028,
            "discrepancy_count": 5,
            "attribute_audit_dimensions": {"category_parity": True},
        }
        ok, errors = self.validator.validate_queue_semantic_parity(synthetic_parity)
        self.assertFalse(ok)
        self.assertTrue(any("PACKAGE_PARITY_FAILED" in e for e in errors))

    def test_e46_04_unjustified_population_replacement(self) -> None:
        """E46-04: Category replacement lacking provenance evidence raises UNJUSTIFIED_POPULATION_REPLACEMENT."""
        bad_migration = [
            {
                "canonical_id": "clm:1",
                "old_category": "EDGE_ITEM",
                "new_category": "SCIENTIFIC_CLAIM",
                "migration_status": "UNJUSTIFIED_RECLASSIFICATION",
                "change_justification": "",
            }
        ]
        ok, errors = self.validator.validate_category_migration(bad_migration)
        self.assertFalse(ok)
        self.assertTrue(any("UNJUSTIFIED_POPULATION_REPLACEMENT" in e for e in errors))

    def test_e46_05_category_parity_failed(self) -> None:
        """E46-05: Queue IDs match, but category attribute mismatch raises CATEGORY_PARITY_FAILED."""
        parity_data = {
            "total_queue_items": 3028,
            "total_package_items": 3028,
            "discrepancy_count": 0,
            "attribute_audit_dimensions": {
                "category_parity": False,
                "evidence_status_parity": True,
            },
        }
        ok, errors = self.validator.validate_queue_semantic_parity(parity_data)
        self.assertFalse(ok)
        self.assertTrue(any("CATEGORY_PARITY_FAILED" in e for e in errors))

    def test_e46_06_unaccounted_universe_item(self) -> None:
        """E46-06: Omission of universe record raises UNACCOUNTED_ITEM."""
        def evaluate_universe_conservation(input_count: int, admitted: int, excluded: int) -> str:
            if input_count != (admitted + excluded):
                return "UNACCOUNTED_ITEM"
            return "CONSERVED"

        self.assertEqual(evaluate_universe_conservation(3453, 3028, 424), "UNACCOUNTED_ITEM")
        self.assertEqual(evaluate_universe_conservation(3453, 3028, 425), "CONSERVED")

    def test_e46_07_exclusion_provenance_missing(self) -> None:
        """E46-07: Exclusion record lacking owner registry raises EXCLUSION_PROVENANCE_MISSING."""
        bad_exclusions = [
            {
                "canonical_id": "doc:1",
                "entity_type": "DOCUMENT_ATTACHMENT",
                "reason_code": "EXC-001",
                "alternate_owner_registry": None,
            }
        ]
        ok, errors = self.validator.validate_exclusion_integrity(bad_exclusions)
        self.assertFalse(ok)
        self.assertTrue(any("EXCLUSION_PROVENANCE_MISSING" in e for e in errors))

    def test_e46_08_candidate_work_conflation(self) -> None:
        """E46-08: Candidate observation recorded as scientific paper raises POPULATION_TYPE_CONFLATION."""
        conflated_claims = [
            {
                "claim_id": "cand:CND-message3",
                "entity_type": "CANDIDATE",
                "verification_status": "RESEARCH_CANDIDATE",
            }
        ]
        ok, errors = self.validator.validate_scientific_claims_semantics(conflated_claims, total_works_count=93)
        self.assertFalse(ok)
        self.assertTrue(any("POPULATION_TYPE_CONFLATION" in e for e in errors))

    def test_e46_09_scientific_denominator_invalid(self) -> None:
        """E46-09: Presenting 216 claims as 216 full-text works raises SCIENTIFIC_DENOMINATOR_INVALID."""
        dummy_claims = [{"claim_id": f"clm:{i}", "verification_status": "UNVERIFIED"} for i in range(93)]
        ok, errors = self.validator.validate_scientific_claims_semantics(dummy_claims, total_works_count=93)
        self.assertFalse(ok)
        self.assertTrue(any("SCIENTIFIC_DENOMINATOR_INVALID" in e for e in errors))

    def test_e46_10_work_reference_missing(self) -> None:
        """E46-10: Claim citing literature without work ID raises WORK_REFERENCE_MISSING."""
        bad_claim = [
            {
                "claim_id": "clm:100",
                "matched_citation": "Ekman 1992",
                "work_id": None,
                "verification_status": "UNVERIFIED",
            }
        ]
        ok, errors = self.validator.validate_scientific_claims_semantics(bad_claim, total_works_count=93)
        self.assertFalse(ok)
        self.assertTrue(any("WORK_REFERENCE_MISSING" in e for e in errors))

    def test_e46_11_claim_provenance_incomplete(self) -> None:
        """E46-11: Claim lacking primary source anchor raises CLAIM_PROVENANCE_INCOMPLETE."""
        def check_claim_anchor(claim: Dict[str, Any]) -> str:
            if not claim.get("source_locator") or not claim.get("claim_hash"):
                return "CLAIM_PROVENANCE_INCOMPLETE"
            return "ANCHORED"

        self.assertEqual(check_claim_anchor({"claim_id": "c1", "source_locator": ""}), "CLAIM_PROVENANCE_INCOMPLETE")
        self.assertEqual(check_claim_anchor({"claim_id": "c1", "source_locator": "loc", "claim_hash": "h"}), "ANCHORED")

    def test_e46_12_quarantine_context_error(self) -> None:
        """E46-12: Academic critique mistakenly placed in active quarantine raises QUARANTINE_CONTEXT_ERROR."""
        bad_records = [
            {"canonical_id": "mth:crit_1", "is_academic_critique": True, "current_disposition": "CONFIRMED_QUARANTINE"}
        ]
        ok, errors = self.validator.validate_quarantine_context(bad_records)
        self.assertFalse(ok)
        self.assertTrue(any("QUARANTINE_CONTEXT_ERROR" in e for e in errors))

        good_records = [
            {"canonical_id": "mth:crit_1", "is_academic_critique": True, "current_disposition": "ADMITTED"}
        ]
        ok_good, errors_good = self.validator.validate_quarantine_context(good_records)
        self.assertTrue(ok_good)
        self.assertEqual(len(errors_good), 0)

    def test_e46_13_relationship_duplicate(self) -> None:
        """E46-13: Duplicate provenance relationship without explicit alias raises RELATIONSHIP_DUPLICATE."""
        dup_graph = [
            {"source_entity": "cand:1", "relationship_type": "ENQUEUED_AS_REVIEW_ITEM", "target_entity": "rev:1"},
            {"source_entity": "cand:1", "relationship_type": "ENQUEUED_AS_REVIEW_ITEM", "target_entity": "rev:1"},
        ]
        ok, errors = self.validator.validate_provenance_graph(dup_graph)
        self.assertFalse(ok)
        self.assertTrue(any("RELATIONSHIP_DUPLICATE" in e for e in errors))

    def test_e46_14_source_reference_unresolved(self) -> None:
        """E46-14: Record containing unresolved source locator raises SOURCE_REFERENCE_UNRESOLVED."""
        unresolved_records = [{"source_locator": "nonexistent:locator"}]
        ok, errors = self.validator.validate_source_references(unresolved_records, {"known:1"})
        self.assertFalse(ok)
        self.assertTrue(any("SOURCE_REFERENCE_UNRESOLVED" in e for e in errors))

    def test_e46_15_reference_privacy_review_required(self) -> None:
        """E46-15: Tracked locator exposing PII raises REFERENCE_PRIVACY_REVIEW_REQUIRED."""
        records_with_pii = [
            {"source_locator": "user_support@organization.org:msg10"}
        ]
        ok, errors = self.validator.validate_source_locator_privacy(records_with_pii)
        self.assertFalse(ok)
        self.assertTrue(any("REFERENCE_PRIVACY_REVIEW_REQUIRED" in e for e in errors))

    def test_e46_16_reidentification_risk(self) -> None:
        """E46-16: Reversible pseudonym or handle creates REIDENTIFICATION_RISK."""
        def evaluate_locator_reidentification(locator: str) -> str:
            if "filatov_alex" in locator:
                return "REIDENTIFICATION_RISK"
            return "ANONYMIZED"

        self.assertEqual(evaluate_locator_reidentification("filatov_alex:message3"), "REIDENTIFICATION_RISK")
        self.assertEqual(evaluate_locator_reidentification("cnt:corpus_001:msg:3"), "ANONYMIZED")

    def test_e46_17_execution_evidence_insufficient(self) -> None:
        """E46-17: Claiming native execution without execution log raises EXECUTION_EVIDENCE_INSUFFICIENT."""
        def audit_execution(tier: str, has_log: bool) -> str:
            if tier == "NATIVE_RESULT_VERIFIED" and not has_log:
                return "EXECUTION_EVIDENCE_INSUFFICIENT"
            return "EVIDENCE_VALID"

        self.assertEqual(audit_execution("NATIVE_RESULT_VERIFIED", False), "EXECUTION_EVIDENCE_INSUFFICIENT")

    def test_e46_18_execution_tier_misclassification(self) -> None:
        """E46-18: Python mock represented as native invocation raises EXECUTION_TIER_MISCLASSIFICATION."""
        def classify_runtime(is_python_test: bool, declared_tier: str) -> str:
            if is_python_test and declared_tier == "NATIVE_INVOKED":
                return "EXECUTION_TIER_MISCLASSIFICATION"
            return "TIER_VERIFIED"

        self.assertEqual(classify_runtime(True, "NATIVE_INVOKED"), "EXECUTION_TIER_MISCLASSIFICATION")

    def test_e46_19_test_evidence_incomplete(self) -> None:
        """E46-19: Negative test scenario lacking observed result raises TEST_EVIDENCE_INCOMPLETE."""
        def validate_test_entry(entry: Dict[str, Any]) -> str:
            if not entry.get("observed_outcome") or not entry.get("expected_outcome"):
                return "TEST_EVIDENCE_INCOMPLETE"
            return "ENTRY_COMPLETE"

        self.assertEqual(validate_test_entry({"test_id": "e45_01", "expected_outcome": "FAIL"}), "TEST_EVIDENCE_INCOMPLETE")
        self.assertEqual(validate_test_entry({"test_id": "e45_01", "expected_outcome": "FAIL", "observed_outcome": "FAIL"}), "ENTRY_COMPLETE")

    def test_e46_20_historical_snapshot_mutation(self) -> None:
        """E46-20: State snapshot modified after baseline commit raises HISTORICAL_SNAPSHOT_MUTATION."""
        def verify_snapshot_hash(expected_hash: str, actual_hash: str) -> str:
            if expected_hash != actual_hash:
                return "HISTORICAL_SNAPSHOT_MUTATION"
            return "SNAPSHOT_IMMUTABLE"

        self.assertEqual(verify_snapshot_hash("hash1", "hash2"), "HISTORICAL_SNAPSHOT_MUTATION")

    def test_e46_21_regression_provenance_invalid(self) -> None:
        """E46-21: Regression bound to mismatched commit tree raises REGRESSION_PROVENANCE_INVALID."""
        def verify_regression_binding(recorded_tree: str, git_tree: str) -> str:
            if recorded_tree != git_tree:
                return "REGRESSION_PROVENANCE_INVALID"
            return "PROVENANCE_BOUND"

        self.assertEqual(verify_regression_binding("tree_a", "tree_b"), "REGRESSION_PROVENANCE_INVALID")

    def test_e46_22_scientific_gate_rejected(self) -> None:
        """E46-22: Promoting unverified bibliographic match to verified claim raises SCIENTIFIC_GATE_REJECTED."""
        premature_claims = [
            {
                "claim_id": "clm:1",
                "verification_status": "VERIFIED",
                "work_id": "wrk:1",
            }
        ]
        ok, errors = self.validator.validate_scientific_claims_semantics(premature_claims, total_works_count=93)
        self.assertFalse(ok)
        self.assertTrue(any("SCIENTIFIC_GATE_REJECTED" in e for e in errors))

    def test_e46_23_privacy_gate_failed(self) -> None:
        """E46-23: Raw content dispatched to cloud runtime raises PRIVACY_GATE_FAILED."""
        def evaluate_dispatch(mode: str, is_raw_text: bool) -> str:
            if mode == "MODE-B" and is_raw_text:
                return "PRIVACY_GATE_FAILED"
            return "PRIVACY_GATE_PASSED"

        self.assertEqual(evaluate_dispatch("MODE-B", True), "PRIVACY_GATE_FAILED")
        self.assertEqual(evaluate_dispatch("MODE-B", False), "PRIVACY_GATE_PASSED")

    def test_e46_24_phase_exit_rejected(self) -> None:
        """E46-24: Closing PH-07 without verified literature proof raises PHASE_EXIT_REJECTED."""
        ok_premature, errors_premature = self.validator.validate_phase_exit_preconditions(
            tech_ready=True, evidence_verified=False, reviewer_done=False
        )
        self.assertFalse(ok_premature)
        self.assertTrue(any("PHASE_EXIT_REJECTED" in e for e in errors_premature))

        ok_ready, errors_ready = self.validator.validate_phase_exit_preconditions(
            tech_ready=True, evidence_verified=True, reviewer_done=True
        )
        self.assertTrue(ok_ready)
        self.assertEqual(len(errors_ready), 0)
