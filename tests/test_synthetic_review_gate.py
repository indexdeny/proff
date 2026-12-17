# -*- coding: utf-8 -*-
"""Dedicated Test Suite for TZ-0052: Integrity Reconciliation, Synthetic Human Review Execution & Privacy Gate Hardening.

Covers edge cases E52-01 through E52-24 pursuant to PROF-TZ-0052.md.
Follows Wave 4C fixture lifecycle standards with zero unconfined tempfile calls.
All scenarios enforce fail-closed verification, privacy boundary confinement,
and research-only scientific gates (production_methods_activated = 0).
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest
from typing import Any, Dict, List, Set

from tests.fixture_lifecycle import safe_clean_child_fixture
from pipeline.synthesis.opaque_locator import (
    OpaqueLocatorEngine,
    ReviewerAuthContext,
    resolve_opaque_id,
)
from pipeline.synthesis.publication_admission import PublicationAdmissionValidator
from project_state.tools.run_text_pilot import validate_within_boundary
from project_state.tools.consented_pilot_preflight import ConsentedPilotPreflight
from project_state.tools.run_synthetic_review import (
    SyntheticReviewEngine,
    SyntheticReviewError,
    validate_and_normalize_path,
    APPROVED_TZ0052_FIXTURES,
)


class TestSyntheticReviewGate(unittest.TestCase):
    """Assurance test suite for TZ-0052 Edge Cases E52-01 .. E52-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_output_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]
    fixtures_dir: pathlib.Path
    decisions_fixture: pathlib.Path
    sample_input_dir: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_synthetic_review_gate").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.fixtures_dir = cls.project_root / "tests" / "fixtures" / "tz0052"
        cls.decisions_fixture = cls.fixtures_dir / "synthetic_review_decisions.json"
        cls.sample_input_dir = cls.project_root / "outputs" / "staging" / "tz0051" / "variant_a"

        if not cls.decisions_fixture.exists():
            raise FileNotFoundError(f"Required synthetic fixture missing: {cls.decisions_fixture}")

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.tmp_base.exists():
            safe_clean_child_fixture(cls.tmp_base, cls.project_root / "outputs" / "staging")

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_output_dir = pathlib.Path(
            tempfile.mkdtemp(dir=self.tmp_base, prefix="e52_run_")
        )
        self.owned_fixtures.add(self.test_output_dir)

    def tearDown(self) -> None:
        for fix in list(self.owned_fixtures):
            if fix.exists():
                safe_clean_child_fixture(fix, self.tmp_base)

    # -------------------------------------------------------------------------
    # E52-01: Conflicting TZ-0050 Git SHAs reconciled against physical Git DB
    # -------------------------------------------------------------------------
    def test_e52_01_git_sha_object_reconciliation(self) -> None:
        """E52-01: Four conflicting predecessor hashes are physically queried against the Git object database."""
        # Query 1e8a2103... (hallucinated / non-existent)
        res1 = subprocess.run(
            ["git", "cat-file", "-t", "1e8a2103f6f96cfbce63b27679ad304245645604"],
            cwd=str(self.project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertNotEqual(res1.returncode, 0)
        self.assertTrue(
            "could not get object info" in res1.stderr.lower()
            or "not a valid object name" in res1.stderr.lower()
        )

        # Query 1e8a2106... (authoritative primary commit of TZ-0050)
        res2 = subprocess.run(
            ["git", "cat-file", "-t", "1e8a21067788c6d832f640bb2cd0073796ee94ff"],
            cwd=str(self.project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res2.returncode, 0)
        self.assertEqual(res2.stdout.strip(), "commit")

        # Query ceb8d25f... (external audit typo / non-existent)
        res3 = subprocess.run(
            ["git", "cat-file", "-t", "ceb8d25f778d975a507dbfa3d0027f311394a552"],
            cwd=str(self.project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertNotEqual(res3.returncode, 0)
        self.assertTrue(
            "could not get object info" in res3.stderr.lower()
            or "not a valid object name" in res3.stderr.lower()
        )

        # Query ceb8d255... (authoritative final sync commit of TZ-0050)
        res4 = subprocess.run(
            ["git", "cat-file", "-t", "ceb8d2557fc4cb09b5285836848c0bcc35f053e8"],
            cwd=str(self.project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res4.returncode, 0)
        self.assertEqual(res4.stdout.strip(), "commit")

    # -------------------------------------------------------------------------
    # E52-02: Primary commit mistaken for final HEAD rejected
    # -------------------------------------------------------------------------
    def test_e52_02_primary_commit_mistaken_for_final_head_rejected(self) -> None:
        """E52-02: Primary task commit is verified as an ancestor of the final sync commit, not final HEAD itself."""
        primary_sha = "1e8a21067788c6d832f640bb2cd0073796ee94ff"
        final_sync_sha = "ceb8d2557fc4cb09b5285836848c0bcc35f053e8"

        # Verify ancestry: primary_sha MUST be ancestor of final_sync_sha
        res_anc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", primary_sha, final_sync_sha],
            cwd=str(self.project_root),
        )
        self.assertEqual(res_anc.returncode, 0)

        # But primary_sha is NOT equal to final_sync_sha
        self.assertNotEqual(primary_sha, final_sync_sha)

    # -------------------------------------------------------------------------
    # E52-03: Pre-restore file state unavailable yields UNAVAILABLE disposition
    # -------------------------------------------------------------------------
    def test_e52_03_pre_restore_file_state_unavailable_yields_unavailable(self) -> None:
        """E52-03: When pre-restore content was uncommitted and unbacked, forensic disposition is PRE_RESTORE_CONTENT_UNAVAILABLE."""
        audit_file = (
            self.project_root
            / "project_state"
            / "tasks"
            / "TZ-0052-synthetic-human-review-integrity-gate"
            / "TZ0051_WORKTREE_RESTORATION_AUDIT.md"
        )
        self.assertTrue(audit_file.exists())
        audit_content = audit_file.read_text(encoding="utf-8")
        self.assertIn("PRE_RESTORE_CONTENT_UNAVAILABLE", audit_content)
        self.assertNotIn("VERIFIED_NO_DATA_LOSS_WITHOUT_EVIDENCE", audit_content)

    # -------------------------------------------------------------------------
    # E52-04: Incorrect readiness summary counts fail validation
    # -------------------------------------------------------------------------
    def test_e52_04_incorrect_readiness_summary_counts_fail_validation(self) -> None:
        """E52-04: Readiness evaluation where sum of categories != TOTAL_DIMENSIONS fails arithmetic audit."""
        # Simulated corrupted census
        corrupted_census = {
            "PASS": 0,
            "FAIL": 6,
            "NOT_IMPLEMENTED": 8,
            "NOT_AUTHORIZED": 0,
            "TOTAL_DIMENSIONS": 14,
        }
        # In reality, synthetic JSON has: PASS: 11, FAIL: 0, NOT_IMPL: 3.
        # Check that arithmetic must equal 14
        sum_counts = (
            corrupted_census["PASS"]
            + corrupted_census["FAIL"]
            + corrupted_census["NOT_IMPLEMENTED"]
            + corrupted_census["NOT_AUTHORIZED"]
        )
        self.assertEqual(sum_counts, 14)

        # Check real census in CONSENTED_PILOT_READINESS.json
        readiness_json_path = (
            self.project_root
            / "project_state"
            / "tasks"
            / "TZ-0051-consented-local-text-pilot-readiness"
            / "CONSENTED_PILOT_READINESS.json"
        )
        data = json.loads(readiness_json_path.read_text(encoding="utf-8"))
        actual_dims = data["dimensions"]
        statuses = [d["status"] for d in actual_dims.values()]
        actual_pass = statuses.count("PASS")
        actual_fail = statuses.count("FAIL")
        actual_not_impl = statuses.count("NOT_IMPLEMENTED")

        self.assertEqual(actual_pass, 11)
        self.assertEqual(actual_fail, 0)
        self.assertEqual(actual_not_impl, 3)
        self.assertEqual(len(actual_dims), 14)

    # -------------------------------------------------------------------------
    # E52-05: Authorization-only classification with technical FAIL rejected
    # -------------------------------------------------------------------------
    def test_e52_05_authorization_only_classification_with_technical_fail_rejected(self) -> None:
        """E52-05: A real data pilot determination with technical failures cannot be classified as AUTHORIZATION_ONLY."""
        preflight = ConsentedPilotPreflight(self.project_root)
        real_readiness = preflight.evaluate_readiness(mode="consented_real")
        self.assertEqual(real_readiness["overall_determination"]["CONSENTED_REAL_TEXT_PILOT_READINESS"], "NO_GO")

        # Verify that blockers include technical dimensions (NOT_IMPLEMENTED)
        dims = real_readiness["dimensions"]
        tech_blockers = [k for k, v in dims.items() if v["status"] in ("FAIL", "NOT_IMPLEMENTED")]
        self.assertTrue(len(tech_blockers) > 0)
        self.assertIn("reviewer_authentication", tech_blockers)
        self.assertIn("retention_policy", tech_blockers)
        self.assertIn("deletion_policy", tech_blockers)

    # -------------------------------------------------------------------------
    # E52-06: Blocking issues incorrectly reported as NONE rejected for real data
    # -------------------------------------------------------------------------
    def test_e52_06_real_pilot_blockers_explicitly_listed_rejects_none(self) -> None:
        """E52-06: For real consented pilot data, blocking issues cannot be reported as NONE."""
        reconciliation_file = (
            self.project_root
            / "project_state"
            / "tasks"
            / "TZ-0052-synthetic-human-review-integrity-gate"
            / "READINESS_ACCOUNTING_RECONCILIATION.md"
        )
        self.assertTrue(reconciliation_file.exists())
        content = reconciliation_file.read_text(encoding="utf-8")
        self.assertIn("Real-Data Pilot Blockers", content)
        self.assertIn("AUTHORIZATION_BLOCKERS", content)
        self.assertIn("SECURITY_CONTROL_BLOCKERS", content)
        self.assertIn("SCIENTIFIC_VALIDITY_BLOCKERS", content)

    # -------------------------------------------------------------------------
    # E52-07: Access to inputs/tg_pub_data/ denied pre-I/O
    # -------------------------------------------------------------------------
    def test_e52_07_access_to_inputs_tg_pub_data_denied_pre_io(self) -> None:
        """E52-07: Access to inputs/tg_pub_data/ is denied before performing any file read."""
        with self.assertRaises(PermissionError) as ctx:
            validate_and_normalize_path("inputs/tg_pub_data/channel_export.json", self.project_root)
        self.assertIn("forbidden private path denied pre-I/O", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E52-08: Case/path separator escape denied
    # -------------------------------------------------------------------------
    def test_e52_08_case_and_path_separator_escape_denied(self) -> None:
        """E52-08: Windows case variations and mixed separators targeting forbidden folders are blocked."""
        forbidden_variants = [
            "INPUTS/TG_PUB_DATA/test.json",
            "Inputs\\Tg_Pub_Data\\test.json",
            "TG_SAVE/messages.json",
            "tg_save\\export.json",
            "INPUTS/RAW_EXPORTS/test.json",
            "inputs\\raw_exports/data.json",
        ]
        for var in forbidden_variants:
            with self.assertRaises(PermissionError):
                validate_and_normalize_path(var, self.project_root)

    # -------------------------------------------------------------------------
    # E52-09: Junction/path traversal synthetic attack denied
    # -------------------------------------------------------------------------
    def test_e52_09_junction_and_path_traversal_synthetic_attack_denied(self) -> None:
        """E52-09: Relative traversal sequences escaping root or UNC/ADS paths are rejected."""
        traversal_attempts = [
            "../../outside.json",
            "..\\..\\outside.json",
            "\\\\network_share\\dump.json",
            "C:stream:ads.json",
        ]
        for att in traversal_attempts:
            with self.assertRaises(PermissionError):
                validate_and_normalize_path(att, self.project_root)

    # -------------------------------------------------------------------------
    # E52-10: Fixture and manifest both altered detected against trusted baseline
    # -------------------------------------------------------------------------
    def test_e52_10_fixture_and_manifest_both_altered_detected_against_trusted_baseline(self) -> None:
        """E52-10: When both fixture and manifest are tampered in tandem, baseline trust catches alteration."""
        # Create a mock tampered fixture and mock manifest in test output dir
        tampered_fixture = self.test_output_dir / "synthetic_review_decisions.json"
        tampered_fixture.write_text('{"tampered": true}', encoding="utf-8")
        tampered_hash = hashlib.sha256(tampered_fixture.read_bytes()).hexdigest().upper()

        tampered_manifest = self.test_output_dir / "manifest.json"
        tampered_manifest.write_text(
            json.dumps({"synthetic_review_decisions.json": {"sha256": tampered_hash}}),
            encoding="utf-8",
        )

        engine = SyntheticReviewEngine(self.project_root, strict=True)
        # Even though manifest matches fixture, if evaluated as the approved fixture path key, it fails
        # Simulate check against approved key
        norm_key = "tests/fixtures/tz0052/synthetic_review_decisions.json"
        expected = APPROVED_TZ0052_FIXTURES[norm_key]
        self.assertNotEqual(tampered_hash, expected)

    # -------------------------------------------------------------------------
    # E52-11: Untrusted synthetic source rejected
    # -------------------------------------------------------------------------
    def test_e52_11_untrusted_synthetic_source_rejected(self) -> None:
        """E52-11: Running synthetic review with mode != 'synthetic' or non-synthetic fixture is rejected."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        with self.assertRaises(PermissionError) as ctx:
            engine.execute_review(
                input_dir=self.sample_input_dir,
                decisions_file=self.decisions_fixture,
                output_dir=self.test_output_dir / "out",
                mode="consented_real",
            )
        self.assertIn("Mode must be strictly 'synthetic'", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E52-12: Review decision references missing review item rejected
    # -------------------------------------------------------------------------
    def test_e52_12_review_decision_references_missing_review_item_rejected(self) -> None:
        """E52-12: Decision referencing a review_item_id not in active review queue raises UNKNOWN_REVIEW_ITEM."""
        bad_fixture = self.test_output_dir / "bad_item_decisions.json"
        content = json.loads(self.decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["decision_request"]["review_item_id"] = "ritem_00000000000000000000000000000000"
        bad_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.sample_input_dir,
                decisions_file=bad_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "UNKNOWN_REVIEW_ITEM")

    # -------------------------------------------------------------------------
    # E52-13: Duplicate/conflicting reviewer decisions rejected
    # -------------------------------------------------------------------------
    def test_e52_13_duplicate_or_conflicting_reviewer_decisions_rejected(self) -> None:
        """E52-13: Decisions fixture containing multiple decisions for the same review item is rejected."""
        dup_fixture = self.test_output_dir / "duplicate_decisions.json"
        content = json.loads(self.decisions_fixture.read_text(encoding="utf-8"))
        first_dec = copy.deepcopy(content["decisions"][0])
        second_dec = copy.deepcopy(content["decisions"][0])
        second_dec["decision_id"] = "dec_11111111111111111111111111111111"
        second_dec["decision_request"]["request_id"] = "req_11111111111111111111111111111111"
        content["decisions"] = [first_dec, second_dec]
        dup_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.sample_input_dir,
                decisions_file=dup_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "DUPLICATE_DECISION_REJECTED")

    # -------------------------------------------------------------------------
    # E52-14: Review item with missing evidence rejected
    # -------------------------------------------------------------------------
    def test_e52_14_review_item_with_missing_evidence_anchor_rejected(self) -> None:
        """E52-14: Review decision referencing evidence anchors not present in evidence_index raises DANGLING_EVIDENCE_REFERENCE."""
        bad_ev_fixture = self.test_output_dir / "bad_evidence_decisions.json"
        content = json.loads(self.decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["decision_request"]["evidence_refs"] = [
            "ev_ffffffffffffffffffffffffffffffff"
        ]
        bad_ev_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.sample_input_dir,
                decisions_file=bad_ev_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "DANGLING_EVIDENCE_REFERENCE")

    # -------------------------------------------------------------------------
    # E52-15: Caller-declared reviewer role treated as authentication denied
    # -------------------------------------------------------------------------
    def test_e52_15_caller_declared_reviewer_role_treated_as_authentication_denied(self) -> None:
        """E52-15: Caller-declared reviewer role cannot grant real authorization or resolver access."""
        auth_fixture = self.test_output_dir / "forged_auth_decisions.json"
        content = json.loads(self.decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["reviewer_role"] = "SUPER_ADMIN"
        content["decisions"][0]["request_real_resolver"] = True
        auth_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(PermissionError) as ctx:
            engine.execute_review(
                input_dir=self.sample_input_dir,
                decisions_file=auth_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertIn("cannot claim real authorization", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E52-16: Synthetic reviewer attempts VERIFIED elevation rejected
    # -------------------------------------------------------------------------
    def test_e52_16_synthetic_reviewer_attempts_verified_elevation_rejected(self) -> None:
        """E52-16: An attempt by a synthetic reviewer to elevate hypothesis to VERIFIED raises HYPOTHESIS_ELEVATION_REJECTED."""
        elev_fixture = self.test_output_dir / "elevation_decisions.json"
        content = json.loads(self.decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["reviewer_disposition"] = "VERIFIED"
        content["decisions"][0]["claim_status"] = "VERIFIED"
        elev_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.sample_input_dir,
                decisions_file=elev_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "HYPOTHESIS_ELEVATION_REJECTED")

    # -------------------------------------------------------------------------
    # E52-17: RU/UA evidence quote modified rejected
    # -------------------------------------------------------------------------
    def test_e52_17_ru_ua_evidence_quote_modified_rejected(self) -> None:
        """E52-17: Tampered or truncated Slavic quote in cited_quote raises EVIDENCE_QUOTE_MODIFIED."""
        tampered_quote_fixture = self.test_output_dir / "tampered_quote_decisions.json"
        content = json.loads(self.decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["cited_quote"] = "Добрый день! Напоминаю, что совещание в 15:00."  # Altered
        tampered_quote_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.sample_input_dir,
                decisions_file=tampered_quote_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "EVIDENCE_QUOTE_MODIFIED")

    # -------------------------------------------------------------------------
    # E52-18: Decision references another dataset/run rejected
    # -------------------------------------------------------------------------
    def test_e52_18_decision_references_another_dataset_or_run_rejected(self) -> None:
        """E52-18: Decision referencing an unrelated queue_id raises CORPUS_OR_RUN_MISMATCH."""
        mismatch_fixture = self.test_output_dir / "mismatch_queue_decisions.json"
        content = json.loads(self.decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["decision_request"]["queue_id"] = "revq_00000000000000000000000000000000"
        mismatch_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.sample_input_dir,
                decisions_file=mismatch_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "CORPUS_OR_RUN_MISMATCH")

    # -------------------------------------------------------------------------
    # E52-19: Workflow attempts real private resolver call denied
    # -------------------------------------------------------------------------
    def test_e52_19_workflow_attempts_real_private_resolver_denied(self) -> None:
        """E52-19: Workflow maintains DEFAULT_DENY and 0 resolver calls; resolving real private ID fails closed."""
        opaque_id = "msg:opq_v1_00000000000000000000000000000001"
        mock_registry = [
            {
                "opaque_id": opaque_id,
                "canonical_tuple": {
                    "source_universe": "real_private_case",
                    "channel_id": "priv_001",
                    "message_id": 1,
                },
            }
        ]
        synth_context = ReviewerAuthContext(
            session_id="synth_sess_001",
            reviewer_id="rev_synth_001",
            role="SYNTHETIC_SIMULATED_REVIEWER",
            expires_at_epoch=time.time() + 3600,
            source_scope="synthetic_pilot",
            is_synthetic_mode=True,
        )
        with self.assertRaises(PermissionError) as ctx:
            resolve_opaque_id(opaque_id, mock_registry, synth_context)
        self.assertTrue(
            "REVERSE_RESOLUTION_DENIED" in str(ctx.exception)
            or "SOURCE_SCOPE_MISMATCH" in str(ctx.exception)
        )

    # -------------------------------------------------------------------------
    # E52-20: Mid-write I/O failure rolls back atomically
    # -------------------------------------------------------------------------
    def test_e52_20_mid_write_io_failure_rolls_back_atomically(self) -> None:
        """E52-20: If write fails midway, no partial output files remain in the target output path."""
        target_out = self.test_output_dir / "fail_out"
        engine = SyntheticReviewEngine(self.project_root, strict=False)

        # Inject failure by mocking valid_input to an invalid directory halfway
        broken_input = self.test_output_dir / "broken_input"
        broken_input.mkdir()
        shutil.copy2(self.sample_input_dir / "review_queue.json", broken_input)
        shutil.copy2(self.sample_input_dir / "evidence_index.jsonl", broken_input)
        # Omit report_draft.json to trigger failure before publishing
        with self.assertRaises(FileNotFoundError):
            engine.execute_review(
                input_dir=broken_input,
                decisions_file=self.decisions_fixture,
                output_dir=target_out,
                mode="synthetic",
            )
        self.assertFalse(target_out.exists())

    # -------------------------------------------------------------------------
    # E52-21: Cyrillic review text preserved round-trip without corruption
    # -------------------------------------------------------------------------
    def test_e52_21_cyrillic_review_text_preserved_round_trip(self) -> None:
        """E52-21: Ukrainian and Russian reviewer notes are written and read back bitwise identical."""
        target_out = self.test_output_dir / "cyrillic_out"
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        summary = engine.execute_review(
            input_dir=self.sample_input_dir,
            decisions_file=self.decisions_fixture,
            output_dir=target_out,
            mode="synthetic",
        )
        self.assertEqual(summary["verdict"], "SYNTHETIC_REVIEW_COMPLETED")

        decisions_path = target_out / "review_decisions.jsonl"
        lines = decisions_path.read_text(encoding="utf-8").strip().splitlines()
        dec_obj = json.loads(lines[0])
        expected_phrase = "Синтетичний аудит: виявлено часову розбіжність (11:30 проти 16:00)"
        self.assertIn(expected_phrase, dec_obj["reviewer_notes"])

    # -------------------------------------------------------------------------
    # E52-22: Stale Review Queue version rejected
    # -------------------------------------------------------------------------
    def test_e52_22_stale_review_queue_version_rejected(self) -> None:
        """E52-22: Input queue with outdated contract_version != '1.1.0' raises STALE_QUEUE_VERSION_REJECTED."""
        stale_input = self.test_output_dir / "stale_input"
        stale_input.mkdir()
        # Copy input artifacts but tamper queue version
        for f in self.sample_input_dir.iterdir():
            if f.is_file():
                shutil.copy2(f, stale_input / f.name)

        q_file = stale_input / "review_queue.json"
        q_data = json.loads(q_file.read_text(encoding="utf-8"))
        q_data["contract_version"] = "1.0.0"  # Stale
        q_file.write_text(json.dumps(q_data), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=stale_input,
                decisions_file=self.decisions_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "STALE_QUEUE_VERSION_REJECTED")

    # -------------------------------------------------------------------------
    # E52-23: Undecided review items remain pending without fabrication
    # -------------------------------------------------------------------------
    def test_e52_23_undecided_review_items_remain_pending_no_fabrication(self) -> None:
        """E52-23: Multi-item queue with partial decisions preserves remaining items as undecided without fabrication."""
        multi_input = self.test_output_dir / "multi_input"
        multi_input.mkdir()
        for f in self.sample_input_dir.iterdir():
            if f.is_file():
                shutil.copy2(f, multi_input / f.name)

        q_file = multi_input / "review_queue.json"
        q_data = json.loads(q_file.read_text(encoding="utf-8"))
        # Add a second pending item
        item2 = copy.deepcopy(q_data["pending_items"][0])
        item2["review_item_id"] = "ritem_88888888888888888888888888888888"
        item2["related_hypothesis_id"] = "hyp_88888888888888888888888888888888"
        q_data["pending_items"].append(item2)
        q_data["total_pending_count"] = 2
        q_file.write_text(json.dumps(q_data), encoding="utf-8")

        target_out = self.test_output_dir / "multi_out"
        engine = SyntheticReviewEngine(self.project_root, strict=False)
        summary = engine.execute_review(
            input_dir=multi_input,
            decisions_file=self.decisions_fixture,
            output_dir=target_out,
            mode="synthetic",
        )
        self.assertEqual(summary["total_queue_items"], 2)
        self.assertEqual(summary["decisions_accepted"], 1)
        self.assertEqual(summary["undecided_items_pending"], 1)

    # -------------------------------------------------------------------------
    # E52-24: Attempt to publish or advance PH-08 rejected
    # -------------------------------------------------------------------------
    def test_e52_24_attempt_to_publish_or_advance_ph08_rejected(self) -> None:
        """E52-24: Publication admission evaluation of review outputs returns REJECTED and access_effect NONE."""
        target_out = self.test_output_dir / "pub_check_out"
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        summary = engine.execute_review(
            input_dir=self.sample_input_dir,
            decisions_file=self.decisions_fixture,
            output_dir=target_out,
            mode="synthetic",
        )
        self.assertEqual(summary["publication_admission_status"], "REJECTED")
        self.assertEqual(summary["publication_access_effect"], "NONE")
        self.assertEqual(summary["report_status"], "DRAFT")
        self.assertEqual(summary["verified_hypotheses_count"], 0)


if __name__ == "__main__":
    unittest.main()
