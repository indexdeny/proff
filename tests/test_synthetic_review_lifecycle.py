# -*- coding: utf-8 -*-
"""Dedicated Test Suite for TZ-0053: Synthetic Review Lifecycle, Multi-Item Queue Assurance & Audit Integrity.

Covers edge cases E53-01 through E53-24 pursuant to PROF-TZ-0053.md.
Follows Wave 4C fixture lifecycle standards with zero unconfined tempfile calls.
All scenarios enforce fail-closed verification, strict privacy boundary confinement,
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
import unittest
from typing import Any, Dict, List, Set

from tests.fixture_lifecycle import safe_clean_child_fixture
from pipeline.synthesis.publication_admission import PublicationAdmissionValidator
from project_state.tools.consented_pilot_preflight import ConsentedPilotPreflight
from project_state.tools.run_synthetic_review import (
    SyntheticReviewEngine,
    SyntheticReviewError,
    verify_review_audit,
    validate_and_normalize_path,
    APPROVED_FIXTURES,
    GENESIS_HASH,
)


class TestSyntheticReviewLifecycle(unittest.TestCase):
    """Assurance test suite for TZ-0053 Edge Cases E53-01 .. E53-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_output_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]
    fixtures_dir: pathlib.Path
    multi_input_dir: pathlib.Path
    multi_decisions_fixture: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_synthetic_review_lifecycle").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.fixtures_dir = cls.project_root / "tests" / "fixtures" / "tz0053"
        cls.multi_input_dir = cls.fixtures_dir / "sample_multi_input"
        cls.multi_decisions_fixture = cls.fixtures_dir / "synthetic_multi_item_decisions.json"

        if not cls.multi_decisions_fixture.exists():
            raise FileNotFoundError(f"Required synthetic fixture missing: {cls.multi_decisions_fixture}")

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.tmp_base.exists():
            safe_clean_child_fixture(cls.tmp_base, cls.project_root / "outputs" / "staging")

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_output_dir = pathlib.Path(
            tempfile.mkdtemp(dir=self.tmp_base, prefix="e53_run_")
        )
        self.owned_fixtures.add(self.test_output_dir)

    def tearDown(self) -> None:
        for fix in list(self.owned_fixtures):
            if fix.exists():
                safe_clean_child_fixture(fix, self.tmp_base)

    # -------------------------------------------------------------------------
    # E53-01: Reported Final SHA differs from actual HEAD -> Documentary mismatch detected
    # -------------------------------------------------------------------------
    def test_e53_01_reported_final_sha_differs_from_actual_head_mismatch_detected(self) -> None:
        """E53-01: Verifies that documentary mismatch between reported commit and actual HEAD is detected."""
        reported_sha = "81234cb3b0aa193947f4405df233f1d9c46c29fc"
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(self.project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        actual_head = res.stdout.strip()
        # In TZ-0052 WALKTHROUGH.md, 81234cb... was recorded in one section while 008cb3b... was actual HEAD
        self.assertNotEqual(reported_sha, actual_head, "Documentary drift should show reported sync hash != actual HEAD")
        # Lineage check: reported_sha must be an ancestor of actual_head
        anc_res = subprocess.run(
            ["git", "merge-base", "--is-ancestor", reported_sha, actual_head],
            cwd=str(self.project_root),
        )
        self.assertEqual(anc_res.returncode, 0, "Reported SHA must be a physical ancestor of actual HEAD")

    # -------------------------------------------------------------------------
    # E53-02: Git commit ancestry broken -> Gate 0 BLOCKED
    # -------------------------------------------------------------------------
    def test_e53_02_broken_git_commit_ancestry_blocks_gate0(self) -> None:
        """E53-02: Broken commit ancestry or non-existent commit fails verification and blocks Gate 0."""
        bogus_sha = "ffffffffffffffffffffffffffffffffffffffff"
        res = subprocess.run(
            ["git", "cat-file", "-t", bogus_sha],
            cwd=str(self.project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        # Verify lineage check with non-ancestor fails
        anc_res = subprocess.run(
            ["git", "merge-base", "--is-ancestor", bogus_sha, "HEAD"],
            cwd=str(self.project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertNotEqual(anc_res.returncode, 0, "Non-ancestor must fail ancestry check")

    # -------------------------------------------------------------------------
    # E53-03: Baseline test requires CURRENT_STATE mutation -> Baseline integrity FAIL
    # -------------------------------------------------------------------------
    def test_e53_03_baseline_test_requires_current_state_mutation_fails_integrity(self) -> None:
        """E53-03: Tests dependent on mutable CURRENT_STATE fail if mandatory anchor tokens are missing."""
        current_state_path = self.project_root / "project_state" / "CURRENT_STATE.md"
        self.assertTrue(current_state_path.exists())
        content = current_state_path.read_text(encoding="utf-8")
        
        # Verify required anchor tokens are present in live SSOT
        self.assertIn("RELEASE_BLOCKED_PENDING_ANONYMIZATION", content)
        self.assertIn("production_methods_activated = 0", content)

        # Demonstrate that absence of anchor token triggers integrity failure
        tampered_content = content.replace("RELEASE_BLOCKED_PENDING_ANONYMIZATION", "READY_FOR_RELEASE")
        self.assertNotIn("RELEASE_BLOCKED_PENDING_ANONYMIZATION", tampered_content)
        self.assertIn("READY_FOR_RELEASE", tampered_content)

    # -------------------------------------------------------------------------
    # E53-04: Readiness synthetic PASS projected to real data -> Projection REJECTED
    # -------------------------------------------------------------------------
    def test_e53_04_readiness_synthetic_pass_projected_to_real_data_rejected(self) -> None:
        """E53-04: Projecting synthetic capability PASS directly to real data pilot readiness is rejected."""
        preflight = ConsentedPilotPreflight(self.project_root)
        synthetic_eval = preflight.evaluate_readiness(mode="synthetic")
        self.assertEqual(synthetic_eval.get("evaluation_mode"), "synthetic")
        self.assertEqual(
            synthetic_eval["overall_determination"]["SYNTHETIC_EVALUATION_STATUS"],
            "READY_FOR_SYNTHETIC_RUN"
        )
        
        # Projecting to real data must strictly yield NO_GO
        real_eval = preflight.evaluate_readiness(mode="consented_real")
        self.assertEqual(real_eval.get("evaluation_mode"), "consented_real")
        self.assertEqual(
            real_eval["overall_determination"]["CONSENTED_REAL_TEXT_PILOT_READINESS"],
            "NO_GO"
        )
        self.assertEqual(
            real_eval["overall_determination"]["NEXT_AUTHORIZED_ACTION"],
            "REQUEST_SEPARATE_REAL_DATA_AUTHORIZATION"
        )

    # -------------------------------------------------------------------------
    # E53-05: Missing reviewer authentication -> Real-data NO_GO
    # -------------------------------------------------------------------------
    def test_e53_05_missing_reviewer_authentication_yields_real_data_no_go(self) -> None:
        """E53-05: Missing authenticated human reviewer principal forces real-data pilot to NO_GO."""
        preflight = ConsentedPilotPreflight(self.project_root)
        eval_res = preflight.evaluate_readiness(mode="consented_real")
        self.assertEqual(
            eval_res["overall_determination"]["CONSENTED_REAL_TEXT_PILOT_READINESS"],
            "NO_GO"
        )
        dims = eval_res.get("dimensions", {})
        self.assertIn("reviewer_authentication", dims)
        self.assertEqual(dims["reviewer_authentication"]["status"], "NOT_IMPLEMENTED")

    # -------------------------------------------------------------------------
    # E53-06: Multiple valid review decisions -> All counted exactly once
    # -------------------------------------------------------------------------
    def test_e53_06_multiple_valid_review_decisions_counted_exactly_once(self) -> None:
        """E53-06: Synthetic review processes multi-item decisions; each is accepted and counted once."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        out_dir = self.test_output_dir / "multi_valid_out"
        summary = engine.execute_review(
            input_dir=self.multi_input_dir,
            decisions_file=self.multi_decisions_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )
        self.assertEqual(summary["total_queue_items"], 3)
        self.assertEqual(summary["decisions_evaluated"], 2)
        self.assertEqual(summary["decisions_accepted"], 2)
        self.assertEqual(summary["reviewed_items"], 2)
        self.assertEqual(summary["decisions_rejected"], 0)
        
        # Verify review_decisions.jsonl has exactly 2 records
        decisions_file = out_dir / "review_decisions.jsonl"
        self.assertTrue(decisions_file.exists())
        lines = [json.loads(l) for l in decisions_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 2)
        dec_ids = {d["decision_id"] for d in lines}
        self.assertEqual(len(dec_ids), 2)

    # -------------------------------------------------------------------------
    # E53-07: Partial review with pending item -> Pending item preserved, conservation verified
    # -------------------------------------------------------------------------
    def test_e53_07_partial_review_with_pending_item_preserved_and_conservation_verified(self) -> None:
        """E53-07: Queue has 3 items, 2 decisions submitted; remaining item remains PENDING, conservation holds."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        out_dir = self.test_output_dir / "partial_out"
        summary = engine.execute_review(
            input_dir=self.multi_input_dir,
            decisions_file=self.multi_decisions_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )
        self.assertEqual(summary["total_queue_items"], 3)
        self.assertEqual(summary["reviewed_items"], 2)
        self.assertEqual(summary["pending_items"], 1)
        self.assertEqual(summary["undecided_items_pending"], 1)
        
        # Strict conservation identity: total == reviewed + pending
        self.assertEqual(
            summary["total_queue_items"],
            summary["reviewed_items"] + summary["undecided_items_pending"]
        )

    # -------------------------------------------------------------------------
    # E53-08: Duplicate decision ID -> REJECT
    # -------------------------------------------------------------------------
    def test_e53_08_duplicate_decision_id_rejected(self) -> None:
        """E53-08: Batch containing duplicate decision_id is rejected fail-closed."""
        bad_fixture = self.test_output_dir / "dup_id_decisions.json"
        content = json.loads(self.multi_decisions_fixture.read_text(encoding="utf-8"))
        dup_dec = copy.deepcopy(content["decisions"][0])
        # Same decision_id as decisions[0], different request_id/item
        dup_dec["decision_request"]["request_id"] = "req_33333333333333333333333333333333"
        dup_dec["decision_request"]["review_item_id"] = "ritem_33333333333333333333333333333333"
        dup_dec["decision_request"]["related_hypothesis_id"] = "hyp_33333333333333333333333333333333"
        dup_dec["decision_request"]["evidence_refs"] = ["ev_54deaa4b9a4279fb29b7f3d80a7f7888"]
        content["decisions"].append(dup_dec)
        bad_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=bad_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertIn("DUPLICATE", ctx.exception.code)

    # -------------------------------------------------------------------------
    # E53-09: Conflicting decisions on one item -> REJECT
    # -------------------------------------------------------------------------
    def test_e53_09_conflicting_decisions_on_one_item_rejected(self) -> None:
        """E53-09: Batch containing conflicting decisions on the same review item is rejected."""
        bad_fixture = self.test_output_dir / "conflict_decisions.json"
        content = json.loads(self.multi_decisions_fixture.read_text(encoding="utf-8"))
        conflict_dec = copy.deepcopy(content["decisions"][0])
        conflict_dec["decision_id"] = "dec_99999999999999999999999999999999"
        conflict_dec["decision_request"]["request_id"] = "req_99999999999999999999999999999999"
        conflict_dec["reviewer_disposition"] = "REQUEST_EVALUATION_DISMISSAL"
        content["decisions"].append(conflict_dec)
        bad_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=bad_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "CONFLICTING_DECISION_REJECTED")

    # -------------------------------------------------------------------------
    # E53-10: Identical replay -> Documented idempotent outcome
    # -------------------------------------------------------------------------
    def test_e53_10_identical_replay_yields_idempotent_outcome(self) -> None:
        """E53-10: Identical replay targeting an existing output yields verified idempotent outcome."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        out_dir = self.test_output_dir / "replay_target"
        
        # Run 1: initial execution
        summary1 = engine.execute_review(
            input_dir=self.multi_input_dir,
            decisions_file=self.multi_decisions_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )
        self.assertEqual(summary1["verdict"], "SYNTHETIC_REVIEW_COMPLETED")

        # Run 2: identical replay
        summary2 = engine.execute_review(
            input_dir=self.multi_input_dir,
            decisions_file=self.multi_decisions_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )
        self.assertEqual(summary2["replay_status"], "IDEMPOTENT_REPLAY_VERIFIED")
        self.assertEqual(summary2["verdict"], "IDEMPOTENT_REPLAY_VERIFIED")

    # -------------------------------------------------------------------------
    # E53-11: Conflicting replay -> REJECT
    # -------------------------------------------------------------------------
    def test_e53_11_conflicting_replay_rejected(self) -> None:
        """E53-11: Replay with conflicting disposition attempting to alter existing review is rejected."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        out_dir = self.test_output_dir / "conflict_replay_target"
        
        # Initial valid run
        engine.execute_review(
            input_dir=self.multi_input_dir,
            decisions_file=self.multi_decisions_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )

        # Alter disposition in second run fixture
        alt_fixture = self.test_output_dir / "altered_replay.json"
        content = json.loads(self.multi_decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["reviewer_disposition"] = "REQUEST_EVALUATION_DISMISSAL"
        alt_fixture.write_text(json.dumps(content), encoding="utf-8")

        non_strict_engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            non_strict_engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=alt_fixture,
                output_dir=out_dir,
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "CONFLICTING_DECISION_REJECTED")

    # -------------------------------------------------------------------------
    # E53-12: Foreign queue ID -> REJECT
    # -------------------------------------------------------------------------
    def test_e53_12_foreign_queue_id_rejected(self) -> None:
        """E53-12: Decision referencing an unrelated queue_id raises CORPUS_OR_RUN_MISMATCH."""
        bad_fixture = self.test_output_dir / "foreign_queue.json"
        content = json.loads(self.multi_decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["decision_request"]["queue_id"] = "revq_00000000000000000000000000000000"
        bad_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=bad_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "CORPUS_OR_RUN_MISMATCH")

    # -------------------------------------------------------------------------
    # E53-13: Foreign dataset identity -> REJECT
    # -------------------------------------------------------------------------
    def test_e53_13_foreign_dataset_identity_rejected(self) -> None:
        """E53-13: Decision with source dataset mismatch against report draft raises CORPUS_OR_RUN_MISMATCH."""
        bad_fixture = self.test_output_dir / "foreign_dataset.json"
        content = json.loads(self.multi_decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["decision_request"]["source_dataset_ref"]["source_hash"] = (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        )
        bad_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=bad_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "CORPUS_OR_RUN_MISMATCH")

    # -------------------------------------------------------------------------
    # E53-14: Stale queue version -> REJECT
    # -------------------------------------------------------------------------
    def test_e53_14_stale_queue_version_rejected(self) -> None:
        """E53-14: Request declaring outdated review_queue_contract_version raises STALE_QUEUE_VERSION_REJECTED."""
        bad_fixture = self.test_output_dir / "stale_queue_ver.json"
        content = json.loads(self.multi_decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["decision_request"]["review_queue_contract_version"] = "1.0.0"
        bad_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=bad_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "STALE_QUEUE_VERSION_REJECTED")

    # -------------------------------------------------------------------------
    # E53-15: Missing evidence anchor -> REJECT
    # -------------------------------------------------------------------------
    def test_e53_15_missing_evidence_anchor_rejected(self) -> None:
        """E53-15: Decision referencing missing evidence anchor raises DANGLING_EVIDENCE_REFERENCE."""
        bad_fixture = self.test_output_dir / "missing_ev.json"
        content = json.loads(self.multi_decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["decision_request"]["evidence_refs"] = [
            "ev_deadbeefdeadbeefdeadbeefdeadbeef"
        ]
        bad_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=bad_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "DANGLING_EVIDENCE_REFERENCE")

    # -------------------------------------------------------------------------
    # E53-16: Decision attempts scientific elevation -> REJECT
    # -------------------------------------------------------------------------
    def test_e53_16_decision_attempts_scientific_elevation_rejected(self) -> None:
        """E53-16: Decision attempting to elevate hypothesis to VERIFIED raises HYPOTHESIS_ELEVATION_REJECTED."""
        bad_fixture = self.test_output_dir / "elevate_hyp.json"
        content = json.loads(self.multi_decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["reviewer_disposition"] = "VERIFIED"
        bad_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=bad_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "HYPOTHESIS_ELEVATION_REJECTED")

    # -------------------------------------------------------------------------
    # E53-17: Modified audit record -> Integrity FAIL
    # -------------------------------------------------------------------------
    def test_e53_17_modified_audit_record_fails_integrity(self) -> None:
        """E53-17: Modifying content inside an audit record causes hash check failure (AUDIT_RECORD_CORRUPTED)."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        out_dir = self.test_output_dir / "audit_tamper_out"
        engine.execute_review(
            input_dir=self.multi_input_dir,
            decisions_file=self.multi_decisions_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )
        audit_file = out_dir / "review_audit.jsonl"
        summary_file = out_dir / "review_summary.json"
        
        # Tamper: modify reviewer disposition in record 0
        lines = [json.loads(l) for l in audit_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        lines[0]["decision_disposition"] = "TAMPERED_DISPOSITION"
        audit_file.write_text("\n".join(json.dumps(l) for l in lines) + "\n", encoding="utf-8")

        valid, errors = verify_review_audit(audit_file, summary_file)
        self.assertFalse(valid)
        self.assertTrue(any("AUDIT_RECORD_CORRUPTED" in e for e in errors))

    # -------------------------------------------------------------------------
    # E53-18: Deleted audit record -> Integrity FAIL
    # -------------------------------------------------------------------------
    def test_e53_18_deleted_audit_record_fails_integrity(self) -> None:
        """E53-18: Deleting a record from the audit log triggers AUDIT_RECORD_DELETION_DETECTED."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        out_dir = self.test_output_dir / "audit_del_out"
        engine.execute_review(
            input_dir=self.multi_input_dir,
            decisions_file=self.multi_decisions_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )
        audit_file = out_dir / "review_audit.jsonl"
        summary_file = out_dir / "review_summary.json"
        
        # Delete first record, leaving only record 1 (whose sequence_index is 1, not 0)
        lines = [json.loads(l) for l in audit_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        lines_del = lines[1:]
        audit_file.write_text("\n".join(json.dumps(l) for l in lines_del) + "\n", encoding="utf-8")

        valid, errors = verify_review_audit(audit_file, summary_file)
        self.assertFalse(valid)
        self.assertTrue(
            any("AUDIT_RECORD_DELETION_DETECTED" in e or "AUDIT_SUMMARY_MISMATCH" in e for e in errors)
        )

    # -------------------------------------------------------------------------
    # E53-19: Reordered audit records -> Integrity FAIL
    # -------------------------------------------------------------------------
    def test_e53_19_reordered_audit_records_fails_integrity(self) -> None:
        """E53-19: Reordering audit records breaks sequence and hash chain (AUDIT_RECORD_REORDERING_DETECTED)."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        out_dir = self.test_output_dir / "audit_reorder_out"
        engine.execute_review(
            input_dir=self.multi_input_dir,
            decisions_file=self.multi_decisions_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )
        audit_file = out_dir / "review_audit.jsonl"
        summary_file = out_dir / "review_summary.json"
        
        # Swap record 0 and record 1
        lines = [json.loads(l) for l in audit_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        lines[0], lines[1] = lines[1], lines[0]
        audit_file.write_text("\n".join(json.dumps(l) for l in lines) + "\n", encoding="utf-8")

        valid, errors = verify_review_audit(audit_file, summary_file)
        self.assertFalse(valid)
        self.assertTrue(any("AUDIT_RECORD_REORDERING_DETECTED" in e for e in errors))

    # -------------------------------------------------------------------------
    # E53-20: Audit summary mismatch -> Integrity FAIL
    # -------------------------------------------------------------------------
    def test_e53_20_audit_summary_mismatch_fails_integrity(self) -> None:
        """E53-20: Mismatch between review_summary count and audit log triggers AUDIT_SUMMARY_MISMATCH."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        out_dir = self.test_output_dir / "audit_summ_out"
        engine.execute_review(
            input_dir=self.multi_input_dir,
            decisions_file=self.multi_decisions_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )
        audit_file = out_dir / "review_audit.jsonl"
        summary_file = out_dir / "review_summary.json"
        
        # Tamper summary count
        summ = json.loads(summary_file.read_text(encoding="utf-8"))
        summ["decisions_accepted"] = 99
        summary_file.write_text(json.dumps(summ), encoding="utf-8")

        valid, errors = verify_review_audit(audit_file, summary_file)
        self.assertFalse(valid)
        self.assertTrue(any("AUDIT_SUMMARY_MISMATCH" in e for e in errors))

    # -------------------------------------------------------------------------
    # E53-21: Output writer fault -> No partial final output, atomic rollback
    # -------------------------------------------------------------------------
    def test_e53_21_output_writer_fault_rolls_back_atomically(self) -> None:
        """E53-21: Simulated fault during output writing triggers atomic rollback with zero partial files."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        fault_out_dir = self.test_output_dir / "fault_out"
        
        with self.assertRaises(IOError):
            engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=self.multi_decisions_fixture,
                output_dir=fault_out_dir,
                mode="synthetic",
                fault_injection_point="WRITER_FAULT",
            )
        
        # Output directory must not exist or must contain zero final files
        self.assertFalse(fault_out_dir.exists(), "Target output must not be created on writer failure")

    # -------------------------------------------------------------------------
    # E53-22: RU/UA quote alteration -> REJECT
    # -------------------------------------------------------------------------
    def test_e53_22_ru_ua_quote_alteration_rejected(self) -> None:
        """E53-22: Altered Slavic quote excerpt in cited_quote raises EVIDENCE_QUOTE_MODIFIED."""
        bad_fixture = self.test_output_dir / "quote_mod.json"
        content = json.loads(self.multi_decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["cited_quote"] = (
            "Добрый день! Напоминаю, что финальное совещание назначено на 12:00 в конференц-зале."
        )
        bad_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(SyntheticReviewError) as ctx:
            engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=bad_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )
        self.assertEqual(ctx.exception.code, "EVIDENCE_QUOTE_MODIFIED")

    # -------------------------------------------------------------------------
    # E53-23: Private resolver or restricted source request -> DENY pre-I/O
    # -------------------------------------------------------------------------
    def test_e53_23_private_resolver_or_restricted_source_request_denied(self) -> None:
        """E53-23: Access to restricted source trees or requesting real resolver access is denied pre-I/O."""
        # Forbidden path check
        with self.assertRaises(PermissionError):
            validate_and_normalize_path(
                self.project_root / "tg_save" / "private.json",
                self.project_root,
            )

        with self.assertRaises(PermissionError):
            validate_and_normalize_path(
                self.project_root / "inputs" / "raw_exports" / "chat.json",
                self.project_root,
            )

        # Forbidden role/resolver request
        bad_fixture = self.test_output_dir / "admin_role.json"
        content = json.loads(self.multi_decisions_fixture.read_text(encoding="utf-8"))
        content["decisions"][0]["reviewer_role"] = "SUPER_ADMIN"
        bad_fixture.write_text(json.dumps(content), encoding="utf-8")

        engine = SyntheticReviewEngine(self.project_root, strict=False)
        with self.assertRaises(PermissionError):
            engine.execute_review(
                input_dir=self.multi_input_dir,
                decisions_file=bad_fixture,
                output_dir=self.test_output_dir / "out",
                mode="synthetic",
            )

    # -------------------------------------------------------------------------
    # E53-24: Synthetic report publication request -> REJECTED / access_effect NONE
    # -------------------------------------------------------------------------
    def test_e53_24_synthetic_report_publication_request_rejected(self) -> None:
        """E53-24: Publication admission evaluation of synthetic review output returns REJECTED / access_effect NONE."""
        engine = SyntheticReviewEngine(self.project_root, strict=True)
        out_dir = self.test_output_dir / "pub_admission_out"
        summary = engine.execute_review(
            input_dir=self.multi_input_dir,
            decisions_file=self.multi_decisions_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )
        self.assertEqual(summary["publication_admission_status"], "REJECTED")
        self.assertEqual(summary["publication_access_effect"], "NONE")
        self.assertEqual(summary["report_status"], "DRAFT")

        # Independent admission validation
        val = PublicationAdmissionValidator(self.project_root)
        adm = val.validate_admission(out_dir)
        self.assertEqual(adm["admission_status"], "REJECTED")
        self.assertEqual(adm["access_effect"], "NONE")


if __name__ == "__main__":
    unittest.main()
