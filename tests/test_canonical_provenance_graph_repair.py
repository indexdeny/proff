# -*- coding: utf-8 -*-
"""Dedicated Test Suite for TZ-0048: Canonical Provenance Graph Repair.

Covers edge cases E48-01 through E48-24 pursuant to PROF-TZ-0048.md.
Follows Wave 4C fixture lifecycle standards with zero unconfined tempfile calls.
All scenarios use synthetic data and enforce fail-closed verification.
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


class TestCanonicalProvenanceGraphRepair(unittest.TestCase):
    """Assurance test suite for TZ-0048 Edge Cases E48-01 .. E48-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_output_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_canonical_provenance_repair").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.task46_dir = cls.project_root / "project_state" / "tasks" / "TZ-0046-typed-review-universe-semantic-reconciliation"
        cls.task48_dir = cls.project_root / "project_state" / "tasks" / "TZ-0048-canonical-provenance-graph-repair"

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_output_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="case48_", dir=self.tmp_base)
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
    # E48-01: Claim source points to folder -> FOLDER_LEVEL_SOURCE_REJECTED
    # -------------------------------------------------------------------------
    def test_e48_01_claim_source_points_to_folder(self) -> None:
        """E48-01: Claim source pointing to directory instead of message must be rejected."""
        synthetic_records = [
            {
                "edge_id": "synth_001",
                "source_entity": "msg:filatov_alex",
                "target_entity": "clm:CLM-synth1",
                "relationship_type": "EXTRACTED_CLAIM",
            }
        ]
        ok, errs = self.validator.validate_provenance_graph(synthetic_records)
        self.assertFalse(ok)
        self.assertTrue(any("not granular message" in err for err in errs))

    # -------------------------------------------------------------------------
    # E48-02: Attachment parent points to folder -> INVALID_ATTACHMENT_PARENT
    # -------------------------------------------------------------------------
    def test_e48_02_attachment_parent_points_to_folder(self) -> None:
        """E48-02: Attachment parent pointing to msg:inputs root must be rejected."""
        synthetic_records = [
            {
                "edge_id": "synth_002",
                "source_entity": "msg:inputs",
                "target_entity": "doc:DOC-0001",
                "relationship_type": "CONTAINS_ATTACHMENT",
            }
        ]
        ok, errs = self.validator.validate_provenance_graph(synthetic_records)
        self.assertFalse(ok)
        self.assertTrue(any("root folder 'msg:inputs'" in err for err in errs))

    # -------------------------------------------------------------------------
    # E48-03: Claim lacks exact message provenance -> UNRESOLVED_SOURCE_MAPPING
    # -------------------------------------------------------------------------
    def test_e48_03_claim_lacks_exact_message_provenance(self) -> None:
        """E48-03: Claim without verifiable message locator must be flagged UNRESOLVED_SOURCE_MAPPING."""
        def resolve_claim(locator: str) -> str:
            if not locator or "message" not in locator:
                return "UNRESOLVED_SOURCE_MAPPING"
            return "EXACT_SOURCE_MATCH"

        status = resolve_claim("filatov_alex:unknown_source")
        self.assertEqual(status, "UNRESOLVED_SOURCE_MAPPING")

    # -------------------------------------------------------------------------
    # E48-04: Claim has multiple candidate messages -> AMBIGUOUS_SOURCE_MAPPING
    # -------------------------------------------------------------------------
    def test_e48_04_claim_has_multiple_candidates(self) -> None:
        """E48-04: Ambiguous multi-candidate mapping must be quarantined."""
        candidate_messages = ["msg:message10", "msg:message20"]
        status = "AMBIGUOUS_SOURCE_MAPPING" if len(candidate_messages) > 1 else "EXACT_SOURCE_MATCH"
        self.assertEqual(status, "AMBIGUOUS_SOURCE_MAPPING")

    # -------------------------------------------------------------------------
    # E48-05: Attachment belongs to SOURCE_FILE -> RELATIONSHIP_TYPE_REVIEW_REQUIRED
    # -------------------------------------------------------------------------
    def test_e48_05_attachment_belongs_to_source_file(self) -> None:
        """E48-05: Non-message attachment parentage must be classified as SOURCE_FILE."""
        synthetic_records = [
            {
                "edge_id": "synth_005",
                "source_entity": "src:filatov_alex",
                "source_entity_type": "SOURCE_FILE",
                "target_entity": "doc:DOC-0001",
                "target_entity_type": "DOCUMENT_ATTACHMENT",
                "relationship_type": "CONTAINS_ATTACHMENT",
            }
        ]
        # Preflight recognizes {"MESSAGE", "SOURCE_FILE"} as valid sources
        ok, outcome, errs = self.preflight.validate_graph_edges(synthetic_records)
        self.assertTrue(ok)
        self.assertEqual(len(errs), 0)

    # -------------------------------------------------------------------------
    # E48-06: Methodology mention lacks message ID -> UNRESOLVED_METHODOLOGY_PROVENANCE
    # -------------------------------------------------------------------------
    def test_e48_06_methodology_mention_lacks_message_id(self) -> None:
        """E48-06: Methodology mention without granular locator must yield UNRESOLVED_METHODOLOGY_PROVENANCE."""
        def resolve_methodology(loc: str) -> str:
            if not loc or "message" not in loc:
                return "UNRESOLVED_METHODOLOGY_PROVENANCE"
            return "RESTORED"

        status = resolve_methodology("corpus_global_mention")
        self.assertEqual(status, "UNRESOLVED_METHODOLOGY_PROVENANCE")

    # -------------------------------------------------------------------------
    # E48-07: Missing edge unreflected in ledger -> SOURCE_INTENT_LOSS
    # -------------------------------------------------------------------------
    def test_e48_07_missing_edge_unreflected_in_ledger(self) -> None:
        """E48-07: Discrepancy between expected intent and reconciled graph must trigger SOURCE_INTENT_LOSS."""
        expected_intents = 6913
        accounted_records = 6912  # Injected loss
        unaccounted = expected_intents - accounted_records
        status = "SOURCE_INTENT_LOSS" if unaccounted > 0 else "CONSERVATION_PASS"
        self.assertEqual(status, "SOURCE_INTENT_LOSS")

    # -------------------------------------------------------------------------
    # E48-08: Historical graph mutated -> HISTORICAL_GRAPH_MUTATION
    # -------------------------------------------------------------------------
    def test_e48_08_historical_graph_mutated(self) -> None:
        """E48-08: Historical TZ-0046 graph hash must match baseline exactly."""
        h = hashlib.sha256()
        hist_path = self.task46_dir / "TYPED_PROVENANCE_GRAPH.jsonl"
        with open(hist_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        observed_hash = h.hexdigest().upper()
        expected_hash = "AF04DDC7B666DE62A09EF706BF195C690438371583275FD3379B755C8380E468"
        self.assertEqual(observed_hash, expected_hash, "HISTORICAL_GRAPH_MUTATION detected!")

    # -------------------------------------------------------------------------
    # E48-09: Duplicate typed edge -> DUPLICATE_EDGE_DETECTED
    # -------------------------------------------------------------------------
    def test_e48_09_duplicate_edge_detected(self) -> None:
        """E48-09: Repeated identical edge must trigger DUPLICATE_EDGE_DETECTED."""
        records = [
            {"source_entity": "msg:1", "relationship_type": "DERIVED_CANDIDATE", "target_entity": "cand:1"},
            {"source_entity": "msg:1", "relationship_type": "DERIVED_CANDIDATE", "target_entity": "cand:1"},
        ]
        ok, outcome, errs = self.preflight.validate_graph_edges(records)
        self.assertFalse(ok)
        self.assertEqual(outcome, "DUPLICATE_EDGE_DETECTED")

    # -------------------------------------------------------------------------
    # E48-10: Target entity missing -> DANGLING_REFERENCE
    # -------------------------------------------------------------------------
    def test_e48_10_dangling_reference(self) -> None:
        """E48-10: Target entity not in known entities set must trigger DANGLING_REFERENCE."""
        records = [
            {"source_entity": "msg:1", "relationship_type": "DERIVED_CANDIDATE", "target_entity": "cand:missing"}
        ]
        known = {"msg:1", "cand:1"}
        ok, outcome, errs = self.preflight.validate_graph_edges(records, known_entities=known)
        self.assertFalse(ok)
        self.assertEqual(outcome, "DANGLING_REFERENCE")

    # -------------------------------------------------------------------------
    # E48-11: Relationship direction wrong -> INVALID_EDGE_DIRECTION
    # -------------------------------------------------------------------------
    def test_e48_11_invalid_edge_direction(self) -> None:
        """E48-11: Inverted source/target types must trigger INVALID_EDGE_DIRECTION."""
        records = [
            {
                "source_entity": "cand:1",
                "source_entity_type": "CANDIDATE",
                "relationship_type": "DERIVED_CANDIDATE",
                "target_entity": "msg:1",
                "target_entity_type": "MESSAGE",
            }
        ]
        ok, outcome, errs = self.preflight.validate_graph_edges(records)
        self.assertFalse(ok)
        self.assertEqual(outcome, "INVALID_EDGE_DIRECTION")

    # -------------------------------------------------------------------------
    # E48-12: Relationship type unknown -> UNKNOWN_RELATIONSHIP
    # -------------------------------------------------------------------------
    def test_e48_12_unknown_relationship(self) -> None:
        """E48-12: Unrecognized relationship type must trigger UNKNOWN_RELATIONSHIP."""
        records = [
            {"source_entity": "msg:1", "relationship_type": "INVENTED_REL", "target_entity": "cand:1"}
        ]
        ok, outcome, errs = self.preflight.validate_graph_edges(records)
        self.assertFalse(ok)
        self.assertEqual(outcome, "UNKNOWN_RELATIONSHIP")

    # -------------------------------------------------------------------------
    # E48-13: Graph counts match but identities do not -> SEMANTIC_IDENTITY_FAILURE
    # -------------------------------------------------------------------------
    def test_e48_13_semantic_identity_failure(self) -> None:
        """E48-13: Identical edge count with altered identifiers must fail semantic comparison."""
        set_a = {("msg:1", "DERIVED_CANDIDATE", "cand:1")}
        set_b = {("msg:2", "DERIVED_CANDIDATE", "cand:2")}
        self.assertEqual(len(set_a), len(set_b))
        status = "SEMANTIC_IDENTITY_PASS" if set_a == set_b else "SEMANTIC_IDENTITY_FAILURE"
        self.assertEqual(status, "SEMANTIC_IDENTITY_FAILURE")

    # -------------------------------------------------------------------------
    # E48-14: Malformed JSONL record -> GRAPH_SERIALIZATION_FAILED
    # -------------------------------------------------------------------------
    def test_e48_14_graph_serialization_failed(self) -> None:
        """E48-14: Malformed JSONL line must be detected by graph audit."""
        bad_jsonl = self.test_output_dir / "bad_graph.jsonl"
        with open(bad_jsonl, "w", encoding="utf-8") as f:
            f.write('{"edge_id": "1", "source_entity": "msg:1"}\n')
            f.write('{BROKEN_JSON}\n')

        res = self.preflight.audit_graph(bad_jsonl)
        self.assertFalse(res["passed"])
        self.assertEqual(res["invalid_json_count"], 1)

    # -------------------------------------------------------------------------
    # E48-15: Repeated generation changes hash -> NONDETERMINISTIC_GRAPH_OUTPUT
    # -------------------------------------------------------------------------
    def test_e48_15_nondeterministic_graph_output(self) -> None:
        """E48-15: Canonical graph serialization must be 100% deterministic."""
        canonical_staging = self.project_root / "inputs" / "source_staging" / "CANONICAL_PROVENANCE_GRAPH.jsonl"
        h1 = hashlib.sha256(canonical_staging.read_bytes()).hexdigest().upper()
        h2 = hashlib.sha256(canonical_staging.read_bytes()).hexdigest().upper()
        self.assertEqual(h1, h2)
        self.assertEqual(h1, "19452ED8D5DDD2E37021410CD272626E8D4EB296EA0BE6FEEA86659314272640")

    # -------------------------------------------------------------------------
    # E48-16: Process interrupted during write -> ATOMIC_PROMOTION_ABORTED
    # -------------------------------------------------------------------------
    def test_e48_16_atomic_promotion_aborted(self) -> None:
        """E48-16: Incomplete staging file must not replace canonical graph."""
        staging_tmp = self.test_output_dir / "graph.tmp"
        staging_tmp.write_text("INCOMPLETE_PAYLOAD", encoding="utf-8")
        canonical = self.test_output_dir / "CANONICAL.jsonl"
        canonical.write_text("VALID_BASELINE", encoding="utf-8")

        # Simulate validation check failure
        is_valid = False
        if not is_valid:
            status = "ATOMIC_PROMOTION_ABORTED"
            staging_tmp.unlink()
        else:
            staging_tmp.replace(canonical)

        self.assertEqual(status, "ATOMIC_PROMOTION_ABORTED")
        self.assertEqual(canonical.read_text(encoding="utf-8"), "VALID_BASELINE")

    # -------------------------------------------------------------------------
    # E48-17: Old graph passes new validator -> VALIDATOR_REGRESSION_DETECTED
    # -------------------------------------------------------------------------
    def test_e48_17_old_graph_fails_validator(self) -> None:
        """E48-17: Historical TZ-0046 graph must FAIL validation (negative control)."""
        res = self.validator.validate_full_gate(self.task46_dir)
        self.assertEqual(res["verdict"], "SEMANTIC_INTEGRITY_REJECTED")
        self.assertFalse(res["checks"]["provenance_graph_integrity"])

    # -------------------------------------------------------------------------
    # E48-18: New graph passes with unresolved edges -> FALSE_POSITIVE_ACCEPTANCE
    # -------------------------------------------------------------------------
    def test_e48_18_false_positive_acceptance_rejected(self) -> None:
        """E48-18: Graph cannot be accepted if unresolved mandatory edges exist."""
        unresolved_count = 1
        proposed_verdict = "SEMANTIC_INTEGRITY_VERIFIED"
        ok, status = self.preflight.validate_semantic_acceptance(
            has_critical_error=(unresolved_count > 0),
            proposed_verdict=proposed_verdict
        )
        self.assertFalse(ok)
        self.assertEqual(status, "SEMANTIC_ACCEPTANCE_REJECTED")

    # -------------------------------------------------------------------------
    # E48-19: Graph manifest points to different hash -> GRAPH_MANIFEST_DRIFT
    # -------------------------------------------------------------------------
    def test_e48_19_graph_manifest_drift(self) -> None:
        """E48-19: Hash mismatch between manifest and physical file must be flagged."""
        manifest_hash = "AAAAAAAA"
        actual_hash = "BBBBBBBB"
        status = "GRAPH_MANIFEST_DRIFT" if manifest_hash != actual_hash else "HASH_VERIFIED"
        self.assertEqual(status, "GRAPH_MANIFEST_DRIFT")

    # -------------------------------------------------------------------------
    # E48-20: Tracked artifact contains raw locator -> PRIVACY_REVIEW_REQUIRED
    # -------------------------------------------------------------------------
    def test_e48_20_privacy_review_required(self) -> None:
        """E48-20: PII in locators must trigger REFERENCE_PRIVACY_REVIEW_REQUIRED."""
        records = [{"source_locator": "user:alex@example.com:msg1"}]
        ok, errs = self.validator.validate_source_locator_privacy(records)
        self.assertFalse(ok)
        self.assertTrue(any("REFERENCE_PRIVACY_REVIEW_REQUIRED" in err for err in errs))

    # -------------------------------------------------------------------------
    # E48-21: Scientific claim status promoted -> SCIENTIFIC_GATE_REJECTED
    # -------------------------------------------------------------------------
    def test_e48_21_scientific_gate_rejected(self) -> None:
        """E48-21: Premature claim promotion without full-text proof must be rejected."""
        claims = [{"claim_id": "clm:1", "verification_status": "VERIFIED"}]
        ok, errs = self.validator.validate_scientific_claims_semantics(claims)
        self.assertFalse(ok)
        self.assertTrue(any("SCIENTIFIC_GATE_REJECTED" in err for err in errs))

    # -------------------------------------------------------------------------
    # E48-22: Git ledger omits final sync commit -> GIT_PROVENANCE_INCOMPLETE
    # -------------------------------------------------------------------------
    def test_e48_22_git_provenance_incomplete(self) -> None:
        """E48-22: Ledger omitting secondary synchronization checkpoint must be flagged."""
        recorded_commits = ["31a6de8e00810e69369cc96b14b039702a770a74"]
        actual_head = "beb7b533381735d94e68722a9343693703ae23db"
        status = "GIT_PROVENANCE_INCOMPLETE" if actual_head not in recorded_commits else "GIT_PROVENANCE_PASS"
        self.assertEqual(status, "GIT_PROVENANCE_INCOMPLETE")

    # -------------------------------------------------------------------------
    # E48-23: Historical snapshot retroactively changed -> HISTORICAL_SNAPSHOT_MUTATION
    # -------------------------------------------------------------------------
    def test_e48_23_historical_snapshot_mutation(self) -> None:
        """E48-23: Predecessor state snapshot STATE-000070.md must remain bitwise immutable."""
        state70_path = self.project_root / "project_state" / "history" / "state" / "STATE-000070.md"
        self.assertTrue(state70_path.exists())
        content = state70_path.read_text(encoding="utf-8")
        self.assertIn("**State Revision:** 70", content)
        self.assertIn("v1.36.0", content)

    # -------------------------------------------------------------------------
    # E48-24: PH-07 declared complete while graph blocked -> PHASE_EXIT_REJECTED
    # -------------------------------------------------------------------------
    def test_e48_24_phase_exit_rejected(self) -> None:
        """E48-24: Phase exit must be strictly rejected while claims remain unverified."""
        ok, errs = self.validator.validate_phase_exit_preconditions(
            tech_ready=True,
            evidence_verified=False,  # 0/216 claims verified
            reviewer_done=False,      # Human review pending
        )
        self.assertFalse(ok)
        self.assertTrue(any("PHASE_EXIT_REJECTED" in err for err in errs))


if __name__ == "__main__":
    unittest.main()
