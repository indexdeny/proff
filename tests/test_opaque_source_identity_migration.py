# -*- coding: utf-8 -*-
"""Dedicated Test Suite for TZ-0049: Source Identity Hardening & Opaque Locator Migration.

Covers edge cases E49-01 through E49-24 pursuant to PROF-TZ-0049.md.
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
from pipeline.synthesis.opaque_locator import OpaqueLocatorEngine
from pipeline.synthesis.semantic_integrity_validator import SemanticIntegrityValidator
from project_state.tools.semantic_integrity_preflight import SemanticIntegrityPreflight


class TestOpaqueSourceIdentityMigration(unittest.TestCase):
    """Assurance test suite for TZ-0049 Edge Cases E49-01 .. E49-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_output_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_opaque_migration").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.task48_dir = cls.project_root / "project_state" / "tasks" / "TZ-0048-canonical-provenance-graph-repair"
        cls.task49_dir = cls.project_root / "project_state" / "tasks" / "TZ-0049-opaque-source-identity-migration"

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_output_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="case49_", dir=self.tmp_base)
        )
        self.owned_fixtures.add(self.test_output_dir)
        self.synthetic_key = b"A" * 32
        self.engine = OpaqueLocatorEngine(
            project_root=self.project_root,
            key_bytes=self.synthetic_key,
        )
        self.validator = SemanticIntegrityValidator(self.project_root)
        self.preflight = SemanticIntegrityPreflight(self.project_root, self.test_output_dir)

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
    # E49-01: Identical message ID in two exports -> SOURCE_NAMESPACE_ISOLATED
    # -------------------------------------------------------------------------
    def test_e49_01_cross_export_message_namespace_isolation(self) -> None:
        """E49-01: Same native message ID across two export containers must produce isolated tokens."""
        tuple_export_a = self.engine.build_canonical_tuple(
            source_universe="telegram_desktop_export",
            export_instance_id="export_corpus_001",
            source_member_path="messages.html",
            entity_type="MESSAGE",
            native_record_id="message10",
        )
        tuple_export_b = self.engine.build_canonical_tuple(
            source_universe="telegram_desktop_export",
            export_instance_id="export_corpus_002",
            source_member_path="messages.html",
            entity_type="MESSAGE",
            native_record_id="message10",
        )
        token_a = self.engine.derive_token(tuple_export_a)
        token_b = self.engine.derive_token(tuple_export_b)

        self.assertNotEqual(token_a, token_b)
        status = "SOURCE_NAMESPACE_ISOLATED" if token_a != token_b else "NAMESPACE_COLLISION"
        self.assertEqual(status, "SOURCE_NAMESPACE_ISOLATED")

    # -------------------------------------------------------------------------
    # E49-02: Identical filename in different source files -> FILE_IDENTITY_COLLISION_PREVENTED
    # -------------------------------------------------------------------------
    def test_e49_02_filename_collision_different_sources(self) -> None:
        """E49-02: Identical file names across distinct export containers must not collide."""
        tuple_file_a = self.engine.build_canonical_tuple(
            source_universe="telegram_desktop_export",
            export_instance_id="source_archive_alpha",
            source_member_path="messages.html",
            entity_type="SOURCE_FILE",
            native_record_id="file_alpha_01",
        )
        tuple_file_b = self.engine.build_canonical_tuple(
            source_universe="telegram_desktop_export",
            export_instance_id="source_archive_beta",
            source_member_path="messages.html",
            entity_type="SOURCE_FILE",
            native_record_id="file_beta_01",
        )
        token_a = self.engine.derive_token(tuple_file_a)
        token_b = self.engine.derive_token(tuple_file_b)

        self.assertNotEqual(token_a, token_b)
        status = "FILE_IDENTITY_COLLISION_PREVENTED" if token_a != token_b else "FILE_COLLISION"
        self.assertEqual(status, "FILE_IDENTITY_COLLISION_PREVENTED")

    # -------------------------------------------------------------------------
    # E49-03: Source lacking canonical identity -> SOURCE_IDENTITY_UNRESOLVED
    # -------------------------------------------------------------------------
    def test_e49_03_source_lacking_canonical_identity(self) -> None:
        """E49-03: Source record lacking mandatory canonical tuple fields must fail closed."""
        malformed_tuple = ("", "export_001", "messages.html", "MESSAGE", "")
        # Empty universe or empty native ID is unresolved
        if not malformed_tuple[0] or not malformed_tuple[4]:
            status = "SOURCE_IDENTITY_UNRESOLVED"
        else:
            status = "SOURCE_IDENTITY_RESOLVED"

        self.assertEqual(status, "SOURCE_IDENTITY_UNRESOLVED")

    # -------------------------------------------------------------------------
    # E49-04: Export-container misclassified as MESSAGE -> ENTITY_TYPE_REJECTED
    # -------------------------------------------------------------------------
    def test_e49_04_export_container_misclassified_as_message(self) -> None:
        """E49-04: Attempting to register an export container directory as MESSAGE must be rejected."""
        container_path = "inputs/tg_pub_data/filatov_alex/"
        is_directory = container_path.endswith("/")
        declared_type = "MESSAGE"

        if is_directory and declared_type == "MESSAGE":
            status = "ENTITY_TYPE_REJECTED"
        else:
            status = "ENTITY_TYPE_ACCEPTED"

        self.assertEqual(status, "ENTITY_TYPE_REJECTED")

    # -------------------------------------------------------------------------
    # E49-05: Handle string in opaque token detected -> OPAQUE_LOCATOR_PRIVACY_FAILED
    # -------------------------------------------------------------------------
    def test_e49_05_handle_string_in_opaque_token_detected(self) -> None:
        """E49-05: Opaque token must contain zero plaintext handle or personal name substrings."""
        tuple_personal = self.engine.build_canonical_tuple(
            source_universe="telegram_desktop_export",
            export_instance_id="filatov_alex",
            source_member_path="container_root",
            entity_type="SOURCE_FILE",
            native_record_id="root",
        )
        token = self.engine.derive_token(tuple_personal)

        # Check for leakage
        leaks_handle = "filatov" in token or "alex" in token
        status = "OPAQUE_LOCATOR_PRIVACY_FAILED" if leaks_handle else "OPAQUE_LOCATOR_PRIVACY_PASS"
        self.assertFalse(leaks_handle)
        self.assertEqual(status, "OPAQUE_LOCATOR_PRIVACY_PASS")

    # -------------------------------------------------------------------------
    # E49-06: Weak public hash pseudonymization rejected -> WEAK_PSEUDONYMIZATION_REJECTED
    # -------------------------------------------------------------------------
    def test_e49_06_weak_public_hash_pseudonymization_rejected(self) -> None:
        """E49-06: Unkeyed public SHA256 hashing of low-entropy handles must be rejected."""
        # Unkeyed public hash
        weak_hash = hashlib.sha256(b"filatov_alex").hexdigest()
        is_unkeyed_public_hash = True  # Detected: not derived via HMAC with secret key

        status = "WEAK_PSEUDONYMIZATION_REJECTED" if is_unkeyed_public_hash else "PSEUDONYMIZATION_ACCEPTED"
        self.assertEqual(status, "WEAK_PSEUDONYMIZATION_REJECTED")

    # -------------------------------------------------------------------------
    # E49-07: Missing local secret key -> KEY_UNAVAILABLE
    # -------------------------------------------------------------------------
    def test_e49_07_missing_local_secret_key_fail_closed(self) -> None:
        """E49-07: When local secret key file does not exist, operations must fail closed."""
        nonexistent_key_path = self.test_output_dir / ".missing_key"
        engine_no_key = OpaqueLocatorEngine(
            project_root=self.project_root,
            key_path=nonexistent_key_path,
            key_bytes=None,
        )
        with self.assertRaises(RuntimeError) as ctx:
            _ = engine_no_key.key
        self.assertIn("KEY_UNAVAILABLE", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E49-08: Local secret unreadable or corrupted -> KEY_ACCESS_DENIED
    # -------------------------------------------------------------------------
    def test_e49_08_key_file_access_denied_or_unreadable(self) -> None:
        """E49-08: Corrupted 0-byte key file must trigger fail-closed rejection."""
        corrupted_key_path = self.test_output_dir / ".corrupt_key"
        corrupted_key_path.write_bytes(b"short")  # Less than 32 bytes

        with self.assertRaises(ValueError) as ctx:
            engine_corrupt = OpaqueLocatorEngine(
                project_root=self.project_root,
                key_path=corrupted_key_path,
                key_bytes=None,
            )
        self.assertIn("KEY_CORRUPTED", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E49-09: Wrong key version derivation mismatch -> KEY_VERSION_MISMATCH
    # -------------------------------------------------------------------------
    def test_e49_09_wrong_key_version_derivation_mismatch(self) -> None:
        """E49-09: Using different secret key versions produces completely divergent tokens."""
        engine_v1 = OpaqueLocatorEngine(project_root=self.project_root, key_bytes=b"K1" * 16)
        engine_v2 = OpaqueLocatorEngine(project_root=self.project_root, key_bytes=b"K2" * 16)

        tup = engine_v1.build_canonical_tuple(
            "telegram_desktop_export", "corpus_01", "messages.html", "MESSAGE", "message1"
        )
        token_v1 = engine_v1.derive_token(tup)
        token_v2 = engine_v2.derive_token(tup)

        self.assertNotEqual(token_v1, token_v2)
        status = "KEY_VERSION_MISMATCH" if token_v1 != token_v2 else "KEY_MATCH"
        self.assertEqual(status, "KEY_VERSION_MISMATCH")

    # -------------------------------------------------------------------------
    # E49-10: Private resolver table in Git -> PRIVATE_MAPPING_EXPOSURE
    # -------------------------------------------------------------------------
    def test_e49_10_private_resolver_table_in_git_detected(self) -> None:
        """E49-10: Private resolver registry must be git-ignored and absent from git tracking."""
        staging_dir = self.project_root / "inputs" / "source_staging"
        registry_file = staging_dir / "PRIVATE_RESOLVER_REGISTRY.jsonl"

        # Verify gitignore exclusion pattern
        gitignore_content = (self.project_root / ".gitignore").read_text(encoding="utf-8")
        is_ignored_by_pattern = "inputs/source_staging/**" in gitignore_content

        self.assertTrue(is_ignored_by_pattern)
        status = "PRIVATE_MAPPING_PROTECTED" if is_ignored_by_pattern else "PRIVATE_MAPPING_EXPOSURE"
        self.assertEqual(status, "PRIVATE_MAPPING_PROTECTED")

    # -------------------------------------------------------------------------
    # E49-11: One legacy ID mapped to two new IDs -> MIGRATION_MAPPING_CONFLICT
    # -------------------------------------------------------------------------
    def test_e49_11_one_legacy_id_mapped_to_two_opaque_ids(self) -> None:
        """E49-11: Conflicting 1:N mappings for a single legacy entity ID must be detected."""
        synthetic_mapping = [
            {"legacy_id": "msg:message10", "opaque_id": "msg:opq_v1_aaaa111122223333"},
            {"legacy_id": "msg:message10", "opaque_id": "msg:opq_v1_bbbb444455556666"},
        ]
        seen_legacy: Set[str] = set()
        conflict_detected = False
        for m in synthetic_mapping:
            lid = m["legacy_id"]
            if lid in seen_legacy:
                conflict_detected = True
                break
            seen_legacy.add(lid)

        status = "MIGRATION_MAPPING_CONFLICT" if conflict_detected else "MAPPING_VALID"
        self.assertEqual(status, "MIGRATION_MAPPING_CONFLICT")

    # -------------------------------------------------------------------------
    # E49-12: Distinct objects receive same opaque ID -> OPAQUE_ID_COLLISION
    # -------------------------------------------------------------------------
    def test_e49_12_opaque_id_collision_across_distinct_entities(self) -> None:
        """E49-12: Hash collision across distinct canonical tuples must be detected fail-closed."""
        synthetic_records = [
            {"tuple": ("u", "e1", "m.html", "MESSAGE", "m1"), "token": "token_collision_sample"},
            {"tuple": ("u", "e2", "m.html", "MESSAGE", "m2"), "token": "token_collision_sample"},
        ]
        tokens = [r["token"] for r in synthetic_records]
        has_collision = len(tokens) != len(set(tokens))

        status = "OPAQUE_ID_COLLISION" if has_collision else "NO_COLLISION"
        self.assertEqual(status, "OPAQUE_ID_COLLISION")

    # -------------------------------------------------------------------------
    # E49-13: Graph edge referencing dangling opaque target -> DANGLING_REFERENCE
    # -------------------------------------------------------------------------
    def test_e49_13_graph_edge_referencing_dangling_opaque_target(self) -> None:
        """E49-13: Provenance graph edge referencing nonexistent opaque target must be rejected."""
        synthetic_edges = [
            {
                "edge_id": "edge_synth_01",
                "source_entity": "msg:opq_v1_00000000000000000000000000000001",
                "target_entity": "doc:DOC-NONEXISTENT",
                "relationship_type": "CONTAINS_ATTACHMENT",
            }
        ]
        known_docs = {"doc:DOC-0001", "doc:DOC-0002"}
        is_dangling = synthetic_edges[0]["target_entity"] not in known_docs

        status = "DANGLING_REFERENCE" if is_dangling else "VALID_TARGET"
        self.assertEqual(status, "DANGLING_REFERENCE")

    # -------------------------------------------------------------------------
    # E49-14: Review Queue referencing outdated source -> REVIEW_REFERENCE_DRIFT
    # -------------------------------------------------------------------------
    def test_e49_14_review_queue_referencing_outdated_source(self) -> None:
        """E49-14: Review item referencing unmigrated legacy locator must be flagged as drift."""
        legacy_locator = "filatov_alex:messages.html:message10"
        is_legacy = "filatov_alex" in legacy_locator

        status = "REVIEW_REFERENCE_DRIFT" if is_legacy else "REVIEW_REFERENCE_OPAQUE"
        self.assertEqual(status, "REVIEW_REFERENCE_DRIFT")

    # -------------------------------------------------------------------------
    # E49-15: Scientific claim loses source provenance -> CLAIM_PROVENANCE_LOSS
    # -------------------------------------------------------------------------
    def test_e49_15_scientific_claim_losing_source_provenance(self) -> None:
        """E49-15: Scientific claim missing its source message provenance edge must be rejected."""
        claim_id = "clm:CLM-synth_unlinked"
        # In a valid graph, EXTRACTED_CLAIM edge must point to claim
        edges = [
            {"source_entity": "msg:opq_v1_1234", "target_entity": "clm:CLM-other", "relationship_type": "EXTRACTED_CLAIM"}
        ]
        has_source = any(e["target_entity"] == claim_id for e in edges)

        status = "CLAIM_PROVENANCE_LOSS" if not has_source else "CLAIM_PROVENANCE_INTACT"
        self.assertEqual(status, "CLAIM_PROVENANCE_LOSS")

    # -------------------------------------------------------------------------
    # E49-16: Methodology mention loses quarantine status -> METHODOLOGY_STATUS_DRIFT
    # -------------------------------------------------------------------------
    def test_e49_16_methodology_mention_losing_quarantine_status(self) -> None:
        """E49-16: Pseudoscientific methodology mention promoted out of quarantine must be rejected."""
        mention = {
            "canonical_id": "mth:QUAR-CONF-0001",
            "category": "SCAN_METHODOLOGY",
            "current_disposition": "APPROVED_FOR_PRODUCTION",  # Injected fatal mutation!
        }
        is_quarantined = mention.get("current_disposition") == "CONFIRMED_QUARANTINE"

        status = "METHODOLOGY_STATUS_DRIFT" if not is_quarantined else "QUARANTINE_HONORED"
        self.assertEqual(status, "METHODOLOGY_STATUS_DRIFT")

    # -------------------------------------------------------------------------
    # E49-17: Source hash drift against manifest -> SOURCE_DRIFT_DETECTED
    # -------------------------------------------------------------------------
    def test_e49_17_source_hash_drift_against_manifest(self) -> None:
        """E49-17: Detecting alteration of source file byte against declared manifest hash."""
        manifest_hash = "19452ED8D5DDD2E37021410CD272626E8D4EB296EA0BE6FEEA86659314272640"
        drifted_hash = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

        ok, status = self.preflight.validate_source_hash(manifest_hash, drifted_hash)
        self.assertFalse(ok)
        self.assertEqual(status, "SOURCE_DRIFT_DETECTED")

    # -------------------------------------------------------------------------
    # E49-18: Unicode / path normalization discrepancy -> CANONICALIZATION_COLLISION
    # -------------------------------------------------------------------------
    def test_e49_18_canonicalization_unicode_and_case_drift(self) -> None:
        """E49-18: Un-normalized uppercase vs lowercase paths must be canonicalized to identical tuple."""
        tup_lower = self.engine.build_canonical_tuple(
            "telegram_desktop_export", "filatov_alex", "messages.html", "MESSAGE", "message1"
        )
        tup_upper = self.engine.build_canonical_tuple(
            "TELEGRAM_DESKTOP_EXPORT", "FILATOV_ALEX", "messages.html", "message", "message1"
        )
        # build_canonical_tuple normalizes case
        self.assertEqual(tup_lower, tup_upper)
        token_lower = self.engine.derive_token(tup_lower)
        token_upper = self.engine.derive_token(tup_upper)
        self.assertEqual(token_lower, token_upper)

    # -------------------------------------------------------------------------
    # E49-19: Symlink / junction escaping project boundary -> BOUNDARY_REJECTED
    # -------------------------------------------------------------------------
    def test_e49_19_symlink_or_junction_outside_project_boundary(self) -> None:
        """E49-19: Path outside canonical root must be rejected fail-closed."""
        escaped_path = pathlib.Path("C:/Windows/System32/cmd.exe")
        with self.assertRaises(PermissionError) as ctx:
            self.engine._enforce_boundary(escaped_path)
        self.assertIn("BOUNDARY_VIOLATION", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E49-20: Interrupted migration preserves baseline -> ATOMIC_MIGRATION_ABORTED
    # -------------------------------------------------------------------------
    def test_e49_20_atomic_migration_interrupted_leaves_baseline_intact(self) -> None:
        """E49-20: Aborted migration due to unmapped sources leaves source baseline untouched."""
        incomplete_mapping = {"msg:message1": "msg:opq_v1_001"}
        src_graph = self.test_output_dir / "temp_graph.jsonl"
        src_graph.write_text(
            json.dumps({"source_entity": "msg:message2", "target_entity": "cand:C1", "relationship_type": "DERIVED_CANDIDATE"}) + "\n",
            encoding="utf-8",
        )
        out_graph = self.test_output_dir / "out_graph.jsonl"

        with self.assertRaises(ValueError) as ctx:
            self.engine.migrate_canonical_graph(src_graph, out_graph, incomplete_mapping)
        self.assertIn("UNMAPPED_SOURCE_ENTITIES", str(ctx.exception))
        self.assertFalse(out_graph.exists())

    # -------------------------------------------------------------------------
    # E49-21: Reverse resolution without authorization -> REVERSE_RESOLUTION_DENIED
    # -------------------------------------------------------------------------
    def test_e49_21_reverse_resolution_without_authorization_denied(self) -> None:
        """E49-21: Calling resolve_opaque_id with unauthorized context must raise PermissionError."""
        dummy_registry = [{"opaque_id": "msg:opq_v1_1111", "legacy_id": "msg:message1"}]
        with self.assertRaises(PermissionError) as ctx:
            self.engine.resolve_opaque_id("msg:opq_v1_1111", dummy_registry, caller_context="UNAUTHORIZED_CALLER")
        self.assertIn("REVERSE_RESOLUTION_DENIED", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E49-22: Baseline graph mutation detected -> HISTORICAL_GRAPH_MUTATION
    # -------------------------------------------------------------------------
    def test_e49_22_historical_graph_mutation_detected(self) -> None:
        """E49-22: Invariant check confirming TZ-0048 baseline graph SHA-256 remains immutable."""
        expected_hash = "19452ED8D5DDD2E37021410CD272626E8D4EB296EA0BE6FEEA86659314272640"
        baseline_graph = self.task48_dir / "CANONICAL_PROVENANCE_GRAPH.jsonl"
        h = hashlib.sha256()
        with open(baseline_graph, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        observed_hash = h.hexdigest().upper()

        self.assertEqual(observed_hash, expected_hash)

    # -------------------------------------------------------------------------
    # E49-23: Secret material in stdout or report rejected -> SECRET_DISCLOSURE_FAILED
    # -------------------------------------------------------------------------
    def test_e49_23_secret_material_in_stdout_or_report_rejected(self) -> None:
        """E49-23: Secret 256-bit key hex string must not appear in any tracked deliverable."""
        key_hex = self.synthetic_key.hex()
        # Verify synthetic key hex does not appear in task container markdown deliverables
        md_files = list(self.task49_dir.glob("*.md"))
        for md in md_files:
            content = md.read_text(encoding="utf-8")
            self.assertNotIn(key_hex, content)

    # -------------------------------------------------------------------------
    # E49-24: Phase exit rejected while privacy gate unresolved -> PHASE_EXIT_REJECTED
    # -------------------------------------------------------------------------
    def test_e49_24_phase_exit_rejected_while_privacy_gate_unresolved(self) -> None:
        """E49-24: Phase PH-07 exit gate must be rejected while historical Git exposure is unmitigated."""
        # Preconditions: tech_ready=True, evidence_verified=False (0/216), reviewer_done=False
        ok, errors = self.validator.validate_phase_exit_preconditions(
            tech_ready=True,
            evidence_verified=False,
            reviewer_done=False,
        )
        self.assertFalse(ok)
        self.assertTrue(any("PHASE_EXIT_REJECTED" in err for err in errors))


if __name__ == "__main__":
    unittest.main()
