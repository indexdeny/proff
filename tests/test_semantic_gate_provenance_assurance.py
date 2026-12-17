# -*- coding: utf-8 -*-
"""Test Suite for TZ-0047: Semantic Gate Provenance Assurance & Forensics.

Covers edge cases E47-01 through E47-24 pursuant to PROF-TZ-0047.md.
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
from project_state.tools.semantic_integrity_preflight import SemanticIntegrityPreflight
from pipeline.synthesis.semantic_integrity_validator import SemanticIntegrityValidator


class TestSemanticGateProvenanceAssurance(unittest.TestCase):
    """Assurance test suite for TZ-0047 Edge Cases E47-01 .. E47-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_output_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_semantic_gate_provenance").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.task46_dir = cls.project_root / "project_state" / "tasks" / "TZ-0046-typed-review-universe-semantic-reconciliation"

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_output_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="case47_", dir=self.tmp_base)
        )
        self.owned_fixtures.add(self.test_output_dir)
        self.preflight = SemanticIntegrityPreflight(self.project_root, self.test_output_dir)
        self.validator = SemanticIntegrityValidator(self.project_root)

    def tearDown(self) -> None:
        if hasattr(self, "owned_fixtures"):
            for fixture in list(self.owned_fixtures):
                if fixture.exists():
                    safe_clean_child_fixture(
                        child_dir=fixture,
                        approved_parent=self.tmp_base,
                        project_root=self.project_root,
                    )

    # -------------------------------------------------------------------------
    # E47-01: Graph Edge Conservation Failure
    # -------------------------------------------------------------------------
    def test_e47_01_graph_edge_conservation_failure(self) -> None:
        """E47-01: Discrepancy between relationship counts and physical records must fail conservation."""
        synthetic_records = [
            {"source_entity": "msg:1", "relationship_type": "DERIVED_CANDIDATE", "target_entity": "cand:1"},
            {"source_entity": "msg:2", "relationship_type": "DERIVED_CANDIDATE", "target_entity": "cand:2"},
        ]
        # Injected defect: declared total is 3, but records count is 2
        is_valid, outcome, details = self.preflight.validate_edge_conservation(synthetic_records, expected_total=3)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "GRAPH_EDGE_CONSERVATION_FAILED")
        self.assertEqual(details["actual_records"], 2)
        self.assertEqual(details["expected_total"], 3)

    # -------------------------------------------------------------------------
    # E47-02: Duplicate Edge Detection
    # -------------------------------------------------------------------------
    def test_e47_02_duplicate_edge_detection(self) -> None:
        """E47-02: Repeated identical typed edge tuple must be rejected."""
        synthetic_records = [
            {
                "source_entity": "msg:100",
                "source_entity_type": "MESSAGE",
                "relationship_type": "DERIVED_CANDIDATE",
                "target_entity": "cand:100",
                "target_entity_type": "CANDIDATE",
            },
            {
                "source_entity": "msg:100",
                "source_entity_type": "MESSAGE",
                "relationship_type": "DERIVED_CANDIDATE",
                "target_entity": "cand:100",
                "target_entity_type": "CANDIDATE",
            },
        ]
        is_valid, outcome, errors = self.preflight.validate_graph_edges(synthetic_records)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "DUPLICATE_EDGE_DETECTED")
        self.assertTrue(any("Duplicate edge" in err for err in errors))

    # -------------------------------------------------------------------------
    # E47-03: Dangling Target Endpoint
    # -------------------------------------------------------------------------
    def test_e47_03_dangling_target_endpoint(self) -> None:
        """E47-03: Edge referencing non-existent target endpoint must fail."""
        known_entities = {"msg:101", "cand:101"}
        synthetic_records = [
            {
                "source_entity": "msg:101",
                "source_entity_type": "MESSAGE",
                "relationship_type": "DERIVED_CANDIDATE",
                "target_entity": "cand:NON_EXISTENT",
                "target_entity_type": "CANDIDATE",
            }
        ]
        is_valid, outcome, errors = self.preflight.validate_graph_edges(synthetic_records, known_entities=known_entities)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "DANGLING_REFERENCE")
        self.assertTrue(any("does not exist" in err for err in errors))

    # -------------------------------------------------------------------------
    # E47-04: Invalid Edge Direction
    # -------------------------------------------------------------------------
    def test_e47_04_invalid_edge_direction(self) -> None:
        """E47-04: Inverted relationship direction must be rejected."""
        # CITES_WORK requires source=CLAIM, target=LITERATURE_REFERENCE
        synthetic_records = [
            {
                "source_entity": "ref:REF01",
                "source_entity_type": "LITERATURE_REFERENCE",  # Inverted source!
                "relationship_type": "CITES_WORK",
                "target_entity": "clm:CLM01",
                "target_entity_type": "CLAIM",  # Inverted target!
            }
        ]
        is_valid, outcome, errors = self.preflight.validate_graph_edges(synthetic_records)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "INVALID_EDGE_DIRECTION")

    # -------------------------------------------------------------------------
    # E47-05: Unknown Relationship Type
    # -------------------------------------------------------------------------
    def test_e47_05_unknown_relationship_type(self) -> None:
        """E47-05: Unregistered relationship type must be rejected."""
        synthetic_records = [
            {
                "source_entity": "msg:1",
                "source_entity_type": "MESSAGE",
                "relationship_type": "UNKNOWN_CUSTOM_REL",
                "target_entity": "cand:1",
                "target_entity_type": "CANDIDATE",
            }
        ]
        is_valid, outcome, errors = self.preflight.validate_graph_edges(synthetic_records)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "UNKNOWN_RELATIONSHIP")

    # -------------------------------------------------------------------------
    # E47-06: Same String ID Across Types (Positive Behavior)
    # -------------------------------------------------------------------------
    def test_e47_06_typed_identity_preservation_across_types(self) -> None:
        """E47-06: Same string ID used across distinct entity types preserves independent identity."""
        synthetic_entities = [
            {"entity_type": "MESSAGE", "canonical_id": "item_123"},
            {"entity_type": "CANDIDATE", "canonical_id": "item_123"},
            {"entity_type": "REVIEW_ITEM", "canonical_id": "item_123"},
        ]
        is_valid, outcome, messages = self.preflight.validate_typed_identities(synthetic_entities)
        self.assertTrue(is_valid)
        self.assertEqual(outcome, "TYPED_IDENTITY_PRESERVED")
        self.assertGreater(len(messages), 0)

    # -------------------------------------------------------------------------
    # E47-07: Typed ID Collision
    # -------------------------------------------------------------------------
    def test_e47_07_typed_id_collision_detection(self) -> None:
        """E47-07: Collision on identical (entity_type, canonical_id) must be rejected."""
        synthetic_entities = [
            {"entity_type": "CLAIM", "canonical_id": "clm:001"},
            {"entity_type": "CLAIM", "canonical_id": "clm:001"},  # Collision!
        ]
        is_valid, outcome, errors = self.preflight.validate_typed_identities(synthetic_entities)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "TYPED_ID_COLLISION")

    # -------------------------------------------------------------------------
    # E47-08: SOURCE_FILE Census Scope Mismatch
    # -------------------------------------------------------------------------
    def test_e47_08_source_census_scope_mismatch(self) -> None:
        """E47-08: Scope confusion between raw export (273) and message-bearing (89) must fail."""
        discovered = [f"file_{i}.html" for i in range(89)]
        is_valid, outcome = self.preflight.validate_source_census(discovered, expected_scope="PHYSICAL_EXPORT_ARCHIVE")
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "SOURCE_CENSUS_MISMATCH")

    # -------------------------------------------------------------------------
    # E47-09: MESSAGE Census Population Drift
    # -------------------------------------------------------------------------
    def test_e47_09_message_census_drift_detection(self) -> None:
        """E47-09: Deviation from authoritative 7,146 message count must be caught."""
        # Unvetted substring figure 8,918 injected
        is_valid, outcome = self.preflight.validate_message_census(counted_messages=8918, authoritative_count=7146)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "MESSAGE_CENSUS_DRIFT")

    # -------------------------------------------------------------------------
    # E47-10: Unjustified Reclassification Detection
    # -------------------------------------------------------------------------
    def test_e47_10_unjustified_reclassification_detection(self) -> None:
        """E47-10: Category reclassification lacking provenance or rationale must fail."""
        records = [
            {
                "canonical_id": "cand:test1",
                "original_category": "COMMUNICATION_STYLE",
                "target_category": "PROFILING_CLAIM",
                "reclassification_rationale": "",  # Missing rationale!
            }
        ]
        is_valid, outcome, errors = self.preflight.validate_reclassification_provenance(records)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "UNJUSTIFIED_RECLASSIFICATION")

    # -------------------------------------------------------------------------
    # E47-11: Count Matching but Identity Drifting
    # -------------------------------------------------------------------------
    def test_e47_11_semantic_mapping_unverified_on_id_drift(self) -> None:
        """E47-11: Equal total count with mismatched canonical IDs must reject mapping verification."""
        base_ids = ["cand:1", "cand:2", "cand:3"]
        drifted_ids = ["cand:1", "cand:2", "cand:SUBSTITUTED"]  # Count is 3, but IDs differ!
        is_valid, outcome = self.preflight.validate_semantic_identity_mapping(base_ids, drifted_ids)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "SEMANTIC_MAPPING_UNVERIFIED")

    # -------------------------------------------------------------------------
    # E47-12: Candidate Granularity Conflation
    # -------------------------------------------------------------------------
    def test_e47_12_candidate_granularity_conflation(self) -> None:
        """E47-12: Conflation of candidate claims (2,216) with base candidates (2,640) must be rejected."""
        is_valid, outcome = self.preflight.validate_candidate_granularity(
            candidate_claims_count=2216, base_candidates_count=2216  # Injected conflation!
        )
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "CANDIDATE_GRANULARITY_CONFLATION")

    # -------------------------------------------------------------------------
    # E47-13: Bibliographic Match Promoting Claim Status
    # -------------------------------------------------------------------------
    def test_e47_13_bibliographic_match_promotion_rejected(self) -> None:
        """E47-13: Matching literature work cannot promote scientific evidence status to VERIFIED."""
        is_valid, outcome = self.preflight.validate_scientific_gate_promotion(
            has_bibliographic_match=True, promoted_status="VERIFIED"
        )
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "SCIENTIFIC_GATE_REJECTED")

    # -------------------------------------------------------------------------
    # E47-14: Exclusion Missing Reason Code
    # -------------------------------------------------------------------------
    def test_e47_14_exclusion_missing_reason_code(self) -> None:
        """E47-14: Excluded item lacking an audit-approved reason code must fail."""
        records = [
            {
                "canonical_id": "cand:excl_1",
                "current_disposition": "EXCLUDED_FROM_REVIEW",
                "reason_code": None,  # Injected missing reason code!
            }
        ]
        is_valid, outcome, errors = self.preflight.validate_exclusion_records(records)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "EXCLUSION_REASON_MISSING")

    # -------------------------------------------------------------------------
    # E47-15: Review Item ID Substituted Under Preserved Count
    # -------------------------------------------------------------------------
    def test_e47_15_queue_identity_drift_detection(self) -> None:
        """E47-15: Item substitution in review queue while preserving total count must be caught."""
        baseline = ["rev:001", "rev:002", "rev:003"]
        mutated = ["rev:001", "rev:999", "rev:003"]  # Count still 3!
        is_valid, outcome = self.preflight.validate_queue_identity_preservation(baseline, mutated)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "QUEUE_IDENTITY_DRIFT")

    # -------------------------------------------------------------------------
    # E47-16: Queue and Package Attribute Parity Failure
    # -------------------------------------------------------------------------
    def test_e47_16_queue_attribute_parity_failure(self) -> None:
        """E47-16: Attribute divergence between Queue item and Package item must fail parity."""
        queue_item = {"canonical_id": "rev:001", "category": "STYLE", "evidence_count": 2, "risk_level": "LOW"}
        package_item = {"canonical_id": "rev:001", "category": "STYLE", "evidence_count": 5, "risk_level": "HIGH"}
        is_valid, outcome = self.preflight.validate_queue_package_parity(queue_item, package_item)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "QUEUE_ATTRIBUTE_PARITY_FAILED")

    # -------------------------------------------------------------------------
    # E47-17: Source Hash Drift Detection
    # -------------------------------------------------------------------------
    def test_e47_17_source_hash_drift_detection(self) -> None:
        """E47-17: Discrepancy between manifest hash and actual artifact hash must fail."""
        manifest_hash = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
        actual_hash = "1111111111111111111111111111111111111111111111111111111111111111"
        is_valid, outcome = self.preflight.validate_source_hash(manifest_hash, actual_hash)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "SOURCE_DRIFT_DETECTED")

    # -------------------------------------------------------------------------
    # E47-18: Tracked Locator Disclosing Private Identity
    # -------------------------------------------------------------------------
    def test_e47_18_tracked_locator_privacy_review(self) -> None:
        """E47-18: Locators bearing private personal handles must trigger privacy review."""
        locator = "tg_export/messages/filatov_alex/message_001.json"
        is_valid, outcome = self.preflight.validate_locator_privacy(locator)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "REFERENCE_PRIVACY_REVIEW_REQUIRED")

    # -------------------------------------------------------------------------
    # E47-19: Unknown Scientific Evidence Status
    # -------------------------------------------------------------------------
    def test_e47_19_unknown_scientific_status_rejected(self) -> None:
        """E47-19: Unregistered scientific evidence status must be rejected."""
        is_valid, outcome = self.preflight.validate_scientific_evidence_status("CERTIFIED_TRUTH")
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "UNKNOWN_STATUS_REJECTED")

    # -------------------------------------------------------------------------
    # E47-20: Fatal Mutation Yields False Positive PASS
    # -------------------------------------------------------------------------
    def test_e47_20_fatal_mutation_gate_false_positive(self) -> None:
        """E47-20: Detecting when a gate improperly issues PASS despite a fatal mutation."""
        is_valid, outcome = self.preflight.audit_gate_false_positive(
            gate_verdict="SEMANTIC_INTEGRITY_VERIFIED", contains_fatal_mutation=True
        )
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "FALSE_POSITIVE_GATE")

    # -------------------------------------------------------------------------
    # E47-21: E46-01 Scenario Misalignment
    # -------------------------------------------------------------------------
    def test_e47_21_e46_01_scenario_misalignment(self) -> None:
        """E47-21: Test testing string occurrence instead of typed identity isolation must be flagged."""
        is_valid, outcome = self.preflight.audit_e46_scenario_coverage(
            scenario_id="E46-01",
            tested_behavior="assert 'test' in code_string",
            expected_behavior="typed_identity_isolation_check",
        )
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "E46_COVERAGE_GAP")

    # -------------------------------------------------------------------------
    # E47-22: E46-24 Scenario Misalignment
    # -------------------------------------------------------------------------
    def test_e47_22_e46_24_scenario_misalignment(self) -> None:
        """E47-22: Test testing local dictionary instead of phase exit gate must be flagged."""
        is_valid, outcome = self.preflight.audit_e46_scenario_coverage(
            scenario_id="E46-24",
            tested_behavior="local_dict_lookup",
            expected_behavior="phase_exit_precondition_check",
        )
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "E46_COVERAGE_GAP")

    # -------------------------------------------------------------------------
    # E47-23: Historical Snapshot Mutation
    # -------------------------------------------------------------------------
    def test_e47_23_historical_snapshot_mutation(self) -> None:
        """E47-23: Mutation of historical immutable snapshot must be detected."""
        orig_hash = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999"
        curr_hash = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889990"
        is_valid, outcome = self.preflight.validate_historical_snapshot(orig_hash, curr_hash)
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "HISTORICAL_SNAPSHOT_MUTATION")

    # -------------------------------------------------------------------------
    # E47-24: Semantic Gate PASS Upon Critical Error
    # -------------------------------------------------------------------------
    def test_e47_24_semantic_acceptance_rejected_on_critical_defect(self) -> None:
        """E47-24: Critical forensic errors must prevent semantic gate acceptance."""
        is_valid, outcome = self.preflight.validate_semantic_acceptance(
            has_critical_error=True, proposed_verdict="SEMANTIC_INTEGRITY_VERIFIED"
        )
        self.assertFalse(is_valid)
        self.assertEqual(outcome, "SEMANTIC_ACCEPTANCE_REJECTED")


if __name__ == "__main__":
    unittest.main()
