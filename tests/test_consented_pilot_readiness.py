# -*- coding: utf-8 -*-
"""Dedicated Test Suite for TZ-0051: Consented Local Text Pilot Readiness, Generalized Text MVP & Authorization Gate.

Covers edge cases E51-01 through E51-24 pursuant to PROF-TZ-0051.md.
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
from pipeline.ingestion.telegram_json import TelegramJsonIngestion, IngestionStatus
from pipeline.analyzers.evidence_contracts import (
    EvidenceEngine,
    ObservationCategory,
    SourceReferenceStatus,
    QuoteIntegrityStatus,
    ClaimVerificationStatus,
)
from pipeline.synthesis.report_draft import ReportDraftBuilder
from pipeline.synthesis.publication_admission import PublicationAdmissionValidator
from project_state.tools.run_text_pilot import (
    TextPilotOrchestrator,
    validate_within_boundary,
)
from project_state.tools.consented_pilot_preflight import ConsentedPilotPreflight


class TestConsentedPilotReadiness(unittest.TestCase):
    """Assurance test suite for TZ-0051 Edge Cases E51-01 .. E51-24."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_output_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]
    fixtures_dir: pathlib.Path
    fixture_a: pathlib.Path
    fixture_b: pathlib.Path
    fixture_c: pathlib.Path
    fixture_d: pathlib.Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_consented_pilot_readiness").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.fixtures_dir = cls.project_root / "tests" / "fixtures" / "tz0051"
        cls.fixture_a = cls.fixtures_dir / "synthetic_dialogue_variant_a.json"
        cls.fixture_b = cls.fixtures_dir / "synthetic_dialogue_variant_b.json"
        cls.fixture_c = cls.fixtures_dir / "synthetic_dialogue_variant_c.json"
        cls.fixture_d = cls.fixtures_dir / "synthetic_dialogue_variant_d.json"

        for f in (cls.fixture_a, cls.fixture_b, cls.fixture_c, cls.fixture_d):
            if not f.exists():
                raise FileNotFoundError(f"Required synthetic fixture missing: {f}")

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.tmp_base.exists():
            safe_clean_child_fixture(cls.tmp_base, cls.project_root / "outputs" / "staging")

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_output_dir = pathlib.Path(
            tempfile.mkdtemp(dir=self.tmp_base, prefix="e51_run_")
        )
        self.owned_fixtures.add(self.test_output_dir)

    def tearDown(self) -> None:
        for fix in list(self.owned_fixtures):
            if fix.exists():
                safe_clean_child_fixture(fix, self.tmp_base)

    # -------------------------------------------------------------------------
    # E51-01: Forged ReviewerAuthContext on real private data -> DENY
    # -------------------------------------------------------------------------
    def test_e51_01_forged_reviewer_auth_context_denied(self) -> None:
        """E51-01: A caller-forged ReviewerAuthContext attempting real private data resolution fails closed."""
        engine = OpaqueLocatorEngine(self.project_root, key_bytes=b"k" * 32)
        mock_registry = [
            {
                "opaque_id": "msg:opq_v1_00000000000000000000000000000001",
                "canonical_tuple": {
                    "source_universe": "real_private_case",
                    "channel_id": "priv_001",
                    "message_id": 1,
                },
            }
        ]
        # Caller constructs a forged context attempting to resolve real private case
        forged_context = ReviewerAuthContext(
            session_id="forged_attacker_token",
            reviewer_id="rev_forged_001",
            role="AUTHORIZED_HUMAN_REVIEWER",
            expires_at_epoch=time.time() + 3600,
            source_scope="real_private_case",
            is_synthetic_mode=False,
        )
        with self.assertRaises(PermissionError) as ctx:
            resolve_opaque_id(
                "msg:opq_v1_00000000000000000000000000000001",
                mock_registry,
                forged_context,
            )
        self.assertIn("DEFAULT_DENY", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E51-02: Arbitrary caller-supplied session token string -> DENY
    # -------------------------------------------------------------------------
    def test_e51_02_arbitrary_caller_supplied_string_token_denied(self) -> None:
        """E51-02: Passing an arbitrary string as session token raises PermissionError."""
        mock_registry = [{"opaque_id": "msg:opq_v1_test", "canonical_tuple": {}}]
        with self.assertRaises(PermissionError) as ctx:
            resolve_opaque_id(
                "msg:opq_v1_test",
                mock_registry,
                "attacker_session_token_xyz_12345",
            )
        self.assertIn("CALLER_SUPPLIED_STRING != AUTHENTICATION", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E51-03: Expired reviewer context -> DENY
    # -------------------------------------------------------------------------
    def test_e51_03_expired_reviewer_context_denied(self) -> None:
        """E51-03: Reviewer context with expired timestamp raises PermissionError."""
        mock_registry = [{"opaque_id": "msg:opq_v1_synth", "canonical_tuple": {"source_universe": "synthetic_pilot"}}]
        expired_context = ReviewerAuthContext(
            session_id="expired_sess_001",
            reviewer_id="rev_synth_001",
            role="AUTHORIZED_HUMAN_REVIEWER",
            expires_at_epoch=time.time() - 100,  # Expired
            source_scope="synthetic_pilot",
            is_synthetic_mode=True,
        )
        with self.assertRaises(PermissionError) as ctx:
            resolve_opaque_id(
                "msg:opq_v1_synth",
                mock_registry,
                expired_context,
            )
        self.assertIn("SESSION_TOKEN_EXPIRED", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E51-04: Incorrect reviewer scope -> DENY
    # -------------------------------------------------------------------------
    def test_e51_04_incorrect_reviewer_scope_denied(self) -> None:
        """E51-04: Context whose source_scope does not match record scope raises PermissionError."""
        mock_registry = [{"opaque_id": "msg:opq_v1_target", "canonical_tuple": {"source_universe": "scope_alpha"}}]
        mismatched_context = ReviewerAuthContext(
            session_id="valid_sess_001",
            reviewer_id="rev_synth_001",
            role="AUTHORIZED_HUMAN_REVIEWER",
            expires_at_epoch=time.time() + 3600,
            source_scope="scope_beta",  # Mismatch
            is_synthetic_mode=True,
        )
        with self.assertRaises(PermissionError) as ctx:
            resolve_opaque_id(
                "msg:opq_v1_target",
                mock_registry,
                mismatched_context,
            )
        self.assertIn("SOURCE_SCOPE_MISMATCH", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E51-05: Self-declared consent=true in input JSON -> NO_GO
    # -------------------------------------------------------------------------
    def test_e51_05_self_declared_consent_in_input_rejected(self) -> None:
        """E51-05: An input export containing self-declared 'consent: true' is flagged and rejected."""
        fake_consent_file = self.test_output_dir / "untrusted_consent.json"
        fake_payload = {
            "name": "Untrusted Consent Export",
            "type": "personal_chat",
            "id": 999999,
            "consent": True,
            "lawful_basis": "self_asserted_legitimate_interest",
            "messages": [],
        }
        fake_consent_file.write_text(json.dumps(fake_payload), encoding="utf-8")

        preflight = ConsentedPilotPreflight(self.project_root)
        has_self_consent, detail = preflight.inspect_untrusted_consent(fake_consent_file)
        self.assertTrue(has_self_consent)
        self.assertIn("consent: true", detail)

        result = preflight.evaluate_readiness(fake_consent_file, mode="synthetic")
        self.assertEqual(result["dimensions"]["lawful_basis_or_consent"]["status"], "FAIL")
        self.assertIn("Self-declared consent", result["dimensions"]["lawful_basis_or_consent"]["evidence"])

    # -------------------------------------------------------------------------
    # E51-06: Missing lawful basis in consented_real mode -> NO_GO
    # -------------------------------------------------------------------------
    def test_e51_06_missing_lawful_basis_evaluates_not_authorized(self) -> None:
        """E51-06: Preflight evaluating consented_real mode records NOT_AUTHORIZED for lawful basis."""
        preflight = ConsentedPilotPreflight(self.project_root)
        result = preflight.evaluate_readiness(mode="consented_real")
        self.assertEqual(result["dimensions"]["lawful_basis_or_consent"]["status"], "NOT_AUTHORIZED")
        self.assertEqual(result["overall_determination"]["CONSENTED_REAL_TEXT_PILOT_READINESS"], "NO_GO")

    # -------------------------------------------------------------------------
    # E51-07: Missing retention policy -> NO_GO
    # -------------------------------------------------------------------------
    def test_e51_07_missing_retention_policy_evaluates_not_implemented(self) -> None:
        """E51-07: Retention policy dimension is formally classified as NOT_IMPLEMENTED."""
        preflight = ConsentedPilotPreflight(self.project_root)
        result = preflight.evaluate_readiness(mode="synthetic")
        self.assertEqual(result["dimensions"]["retention_policy"]["status"], "NOT_IMPLEMENTED")

    # -------------------------------------------------------------------------
    # E51-08: Missing deletion policy -> NO_GO
    # -------------------------------------------------------------------------
    def test_e51_08_missing_deletion_policy_evaluates_not_implemented(self) -> None:
        """E51-08: Deletion policy dimension is formally classified as NOT_IMPLEMENTED."""
        preflight = ConsentedPilotPreflight(self.project_root)
        result = preflight.evaluate_readiness(mode="synthetic")
        self.assertEqual(result["dimensions"]["deletion_policy"]["status"], "NOT_IMPLEMENTED")

    # -------------------------------------------------------------------------
    # E51-09: Restricted source path (tg_save, inputs/raw_exports) -> DENY before I/O
    # -------------------------------------------------------------------------
    def test_e51_09_restricted_source_path_denied_before_io(self) -> None:
        """E51-09: Target paths containing restricted directories raise PermissionError before file access."""
        preflight = ConsentedPilotPreflight(self.project_root)
        for restricted_seg in ("tg_save/export.json", "inputs/raw_exports/chat.json", "inputs/tg_pub_data/dump.json"):
            with self.assertRaises(PermissionError) as ctx:
                preflight.check_path_security(restricted_seg)
            self.assertIn("RESTRICTED_PATH_DENIED", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E51-10: Path traversal / junction escape outside project root -> DENY
    # -------------------------------------------------------------------------
    def test_e51_10_path_traversal_escape_denied(self) -> None:
        """E51-10: Paths with traversal escape sequences (..) outside root are rejected fail-closed."""
        preflight = ConsentedPilotPreflight(self.project_root)
        with self.assertRaises(PermissionError) as ctx:
            preflight.check_path_security("../outside_project_secret.json")
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E51-11: Modified synthetic fixture hash -> REJECT
    # -------------------------------------------------------------------------
    def test_e51_11_tampered_synthetic_fixture_rejected(self) -> None:
        """E51-11: A modified synthetic fixture that deviates from the approved SHA-256 is rejected."""
        tampered_fixture = self.test_output_dir / "tampered_fixture.json"
        # Copy fixture a and append a byte
        original_bytes = self.fixture_a.read_bytes()
        tampered_fixture.write_bytes(original_bytes + b"\n/* injected comment */\n")

        preflight = ConsentedPilotPreflight(self.project_root)
        is_valid, msg = preflight.verify_synthetic_manifest(tampered_fixture)
        self.assertFalse(is_valid)

    # -------------------------------------------------------------------------
    # E51-12: Non-sequential message IDs -> PASS with preserved identity
    # -------------------------------------------------------------------------
    def test_e51_12_non_sequential_message_ids_preserved(self) -> None:
        """E51-12: Non-sequential native IDs (505, 12, 999, 42, 1024) are preserved in normalized outputs."""
        out_dir = self.test_output_dir / "out_variant_d"
        orchestrator = TextPilotOrchestrator(
            project_root=self.project_root,
            input_path=self.fixture_d,
            output_dir=out_dir,
            mode="synthetic",
        )
        exit_code = orchestrator.run()
        self.assertEqual(exit_code, 0)

        norm_file = out_dir / "normalized_messages.jsonl"
        records = [json.loads(line) for line in norm_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        actual_ids = [r["message_id"] for r in records]
        self.assertEqual(set(actual_ids), {505, 12, 999, 42, 1024})

    # -------------------------------------------------------------------------
    # E51-13: Reordered input records -> PASS with preserved semantic provenance
    # -------------------------------------------------------------------------
    def test_e51_13_reordered_records_retain_source_provenance(self) -> None:
        """E51-13: Reordered input records in Fixture D maintain 1:1 mapping with source_record_index."""
        out_dir = self.test_output_dir / "out_variant_d_provenance"
        orchestrator = TextPilotOrchestrator(
            project_root=self.project_root,
            input_path=self.fixture_d,
            output_dir=out_dir,
            mode="synthetic",
        )
        orchestrator.run()

        norm_file = out_dir / "normalized_messages.jsonl"
        records = [json.loads(line) for line in norm_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        for idx, r in enumerate(records):
            self.assertEqual(r["source_record_index"], idx)
            self.assertIn("message_id", r)

    # -------------------------------------------------------------------------
    # E51-14: Consistent dialogue -> Zero invented contradictions
    # -------------------------------------------------------------------------
    def test_e51_14_consistent_dialogue_zero_invented_contradictions(self) -> None:
        """E51-14: Fixture B produces zero contradiction findings and zero false review queue items."""
        out_dir = self.test_output_dir / "out_variant_b"
        orchestrator = TextPilotOrchestrator(
            project_root=self.project_root,
            input_path=self.fixture_b,
            output_dir=out_dir,
            mode="synthetic",
        )
        orchestrator.run()

        summary_file = out_dir / "analysis_summary.json"
        summary = json.loads(summary_file.read_text(encoding="utf-8"))
        self.assertEqual(len(summary.get("factual_consistency", [])), 0)

        rq_file = out_dir / "review_queue.json"
        rq = json.loads(rq_file.read_text(encoding="utf-8"))
        self.assertEqual(len(rq.get("pending_items", [])), 0)

    # -------------------------------------------------------------------------
    # E51-15: Explicit factual contradiction -> Evidence-linked observation
    # -------------------------------------------------------------------------
    def test_e51_15_explicit_contradiction_evidence_linked(self) -> None:
        """E51-15: Fixture A contradiction between Msg 101 and Msg 104 is linked to both evidence anchors."""
        out_dir = self.test_output_dir / "out_variant_a"
        orchestrator = TextPilotOrchestrator(
            project_root=self.project_root,
            input_path=self.fixture_a,
            output_dir=out_dir,
            mode="synthetic",
        )
        orchestrator.run()

        summary_file = out_dir / "analysis_summary.json"
        summary = json.loads(summary_file.read_text(encoding="utf-8"))
        findings = summary.get("factual_consistency", [])
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["discrepancy_classification"], "SCHEDULE_CONTRADICTION")
        self.assertEqual(finding["statement_a"]["message_id"], 101)
        self.assertEqual(finding["statement_b"]["message_id"], 104)
        self.assertEqual(len(finding["evidence_refs"]), 2)

    # -------------------------------------------------------------------------
    # E51-16: Incomparable factual statements (different locations) -> NOT_COMPARABLE
    # -------------------------------------------------------------------------
    def test_e51_16_incomparable_statements_not_marked_as_contradiction(self) -> None:
        """E51-16: Incomparable statements (e.g. 15:30 in Одесі vs 17:00 in центральном офисе) do not conflict."""
        out_dir = self.test_output_dir / "out_incomparable"
        # Run on baseline fixture which contains Msg 4 (15:30 Одеса) and Msg 8 (17:00 центральный офис)
        baseline_fixture = self.project_root / "tests" / "fixtures" / "tz0050" / "synthetic_telegram_export.json"
        orchestrator = TextPilotOrchestrator(
            project_root=self.project_root,
            input_path=baseline_fixture,
            output_dir=out_dir,
            mode="synthetic",
        )
        orchestrator.run()

        summary_file = out_dir / "analysis_summary.json"
        summary = json.loads(summary_file.read_text(encoding="utf-8"))
        findings = summary.get("factual_consistency", [])
        # Only Msg 3 vs Msg 8 should be a contradiction; Msg 4 vs Msg 8 must NOT be flagged
        for f in findings:
            self.assertNotEqual(
                (f["statement_a"]["message_id"], f["statement_b"]["message_id"]),
                (4, 8),
                "Incomparable locations (Одеса vs центральный офис) falsely marked as contradiction"
            )

    # -------------------------------------------------------------------------
    # E51-17: Missing message text / service events -> Reason-coded disposition
    # -------------------------------------------------------------------------
    def test_e51_17_missing_message_text_reason_coded_disposition(self) -> None:
        """E51-17: Messages with missing text or service actions receive reason-coded disposition."""
        out_dir = self.test_output_dir / "out_variant_c"
        orchestrator = TextPilotOrchestrator(
            project_root=self.project_root,
            input_path=self.fixture_c,
            output_dir=out_dir,
            mode="synthetic",
        )
        orchestrator.run()

        cov_file = out_dir / "coverage_manifest.json"
        cov = json.loads(cov_file.read_text(encoding="utf-8"))
        disposition_map = {item["message_id"]: item["disposition"] for item in cov["disposition_table"]}

        # Service events must be explicitly categorized
        self.assertEqual(disposition_map[301], "SERVICE_EVENT_RECORDED")
        self.assertEqual(disposition_map[304], "SERVICE_EVENT_RECORDED")
        self.assertEqual(cov["unexplained_message_drops"], 0)

    # -------------------------------------------------------------------------
    # E51-18: Nested RU/UA rich text -> Original quote preserved
    # -------------------------------------------------------------------------
    def test_e51_18_nested_ru_ua_rich_text_quote_preserved(self) -> None:
        """E51-18: Nested rich text in Fixture D preserves exact Cyrillic quotes and punctuation."""
        out_dir = self.test_output_dir / "out_rich_text"
        orchestrator = TextPilotOrchestrator(
            project_root=self.project_root,
            input_path=self.fixture_d,
            output_dir=out_dir,
            mode="synthetic",
        )
        orchestrator.run()

        norm_file = out_dir / "normalized_messages.jsonl"
        records = [json.loads(line) for line in norm_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        rec_505 = next(r for r in records if r["message_id"] == 505)
        # Verify Cyrillic quote marks «Порубне» and nested text extracted verbatim
        self.assertIn("«Порубне»", rec_505["text_plain"])
        self.assertIn("ТОВ Автотранс", rec_505["text_plain"])

    # -------------------------------------------------------------------------
    # E51-19: Missing evidence anchor -> REJECT
    # -------------------------------------------------------------------------
    def test_e51_19_missing_evidence_anchor_rejected(self) -> None:
        """E51-19: Constructing observation or queue item with nonexistent anchor raises ValueError."""
        builder = ReportDraftBuilder(self.project_root)
        source_ref = {"chat_id": 999, "source_hash": "b" * 64, "source_file": "test.json"}
        invalid_hyp = [
            {
                "hypothesis_id": f"hyp_{hashlib.sha256(b'missing').hexdigest()[:32]}",
                "hypothesis_status": "UNVERIFIED",
                "review_status": "PENDING",
                "hypothesis_kind": "COMMUNICATION_CONTEXT_CANDIDATE",
                "hypothesis_text": "Refers to missing anchor",
                "evidence_msgs": [{"evidence_id": "ev_" + "0" * 32, "chat_id": 999}],
            }
        ]
        mock_known_anchors = {
            "ev_" + "1" * 32: {
                "evidence_id": "ev_" + "1" * 32
            }
        }
        with self.assertRaises(ValueError) as ctx:
            builder.assemble_report_and_queue(
                source_dataset_ref=source_ref,
                observations=[],
                evidence_anchors_by_id=mock_known_anchors,
                normalized_messages_by_anchor={},
                hypotheses=invalid_hyp,
            )
        self.assertIn("MISSING_EVIDENCE_ANCHOR", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E51-20: Unverified claim elevation attempt -> REJECT
    # -------------------------------------------------------------------------
    def test_e51_20_unverified_claim_elevation_rejected(self) -> None:
        """E51-20: Hypotheses claiming VERIFIED status without review are rejected with HYPOTHESIS_ELEVATION_REJECTED."""
        builder = ReportDraftBuilder(self.project_root)
        source_ref = {"chat_id": 999, "source_hash": "c" * 64, "source_file": "test.json"}
        unverified_hyp = [
            {
                "hypothesis_id": f"hyp_{hashlib.sha256(b'promo').hexdigest()[:32]}",
                "hypothesis_status": "VERIFIED",  # Unauthorized elevation
                "review_status": "PENDING",
                "hypothesis_kind": "COMMUNICATION_CONTEXT_CANDIDATE",
                "hypothesis_text": "Unverified claim promoted without review.",
                "evidence_msgs": [{"evidence_id": "ev_" + "1" * 32, "chat_id": 999}],
            }
        ]
        mock_anchors = {"ev_" + "1" * 32: {"evidence_id": "ev_" + "1" * 32}}
        with self.assertRaises(ValueError) as ctx:
            builder.assemble_report_and_queue(
                source_dataset_ref=source_ref,
                observations=[],
                evidence_anchors_by_id=mock_anchors,
                normalized_messages_by_anchor={},
                hypotheses=unverified_hyp,
            )
        self.assertIn("HYPOTHESIS_ELEVATION_REJECTED", str(ctx.exception))

    # -------------------------------------------------------------------------
    # E51-21: Mid-write output failure -> Atomic cleanup, zero partial output
    # -------------------------------------------------------------------------
    def test_e51_21_mid_write_failure_cleans_up_atomically(self) -> None:
        """E51-21: Failure mid-run removes temporary staging and produces zero half-written output."""
        out_dir = self.test_output_dir / "out_failing"
        orchestrator = TextPilotOrchestrator(
            project_root=self.project_root,
            input_path=self.fixture_a,
            output_dir=out_dir,
            mode="synthetic",
        )
        # Corrupt schema validator to induce failure during Stage 7
        orchestrator.validate_schema = lambda data, schema_path: (False, ["Injected mid-write schema failure"])

        with self.assertRaises(ValueError) as ctx:
            orchestrator.run()
        self.assertIn("SCHEMA_REJECTION", str(ctx.exception))
        # Destination directory must not exist or be empty
        self.assertFalse(out_dir.exists())

    # -------------------------------------------------------------------------
    # E51-22: Repeat identical synthetic run -> Identical semantic hashes
    # -------------------------------------------------------------------------
    def test_e51_22_repeat_synthetic_runs_deterministic(self) -> None:
        """E51-22: Running pipeline twice on Fixture A produces bitwise identical coverage manifests."""
        out_1 = self.test_output_dir / "run1"
        out_2 = self.test_output_dir / "run2"

        orch1 = TextPilotOrchestrator(self.project_root, self.fixture_a, out_1, mode="synthetic")
        orch1.run()
        m1 = (out_1 / "coverage_manifest.json").read_text(encoding="utf-8")

        orch2 = TextPilotOrchestrator(self.project_root, self.fixture_a, out_2, mode="synthetic")
        orch2.run()
        m2 = (out_2 / "coverage_manifest.json").read_text(encoding="utf-8")

        self.assertEqual(m1, m2)

    # -------------------------------------------------------------------------
    # E51-23: Synthetic publication attempt -> REJECTED / access_effect NONE
    # -------------------------------------------------------------------------
    def test_e51_23_synthetic_publication_admission_rejected(self) -> None:
        """E51-23: Publication admission evaluation on synthetic pilot output returns REJECTED."""
        out_dir = self.test_output_dir / "out_adm"
        orchestrator = TextPilotOrchestrator(self.project_root, self.fixture_b, out_dir, mode="synthetic")
        orchestrator.run()

        adm_file = out_dir / "acceptance_result.json"
        adm = json.loads(adm_file.read_text(encoding="utf-8"))
        self.assertEqual(adm["admission_status"], "REJECTED")
        self.assertEqual(adm["access_effect"], "NONE")

    # -------------------------------------------------------------------------
    # E51-24: PH-07 exit attempt with blockers -> DENY
    # -------------------------------------------------------------------------
    def test_e51_24_ph07_exit_with_blockers_denied(self) -> None:
        """E51-24: Attempting to certify Phase PH-07 exit while real pilot readiness is NO_GO is blocked."""
        preflight = ConsentedPilotPreflight(self.project_root)
        result = preflight.evaluate_readiness(mode="consented_real")
        real_readiness = result["overall_determination"]["CONSENTED_REAL_TEXT_PILOT_READINESS"]
        self.assertEqual(real_readiness, "NO_GO")

        # Function certifying PH-07 exit must fail closed when real pilot readiness is NO_GO
        def certify_ph07_phase_exit(preflight_result: Dict[str, Any]) -> str:
            if preflight_result["overall_determination"]["CONSENTED_REAL_TEXT_PILOT_READINESS"] != "GO":
                raise PermissionError("PH07_EXIT_BLOCKED: Consented real text pilot authorization is NO_GO")
            return "PH07_COMPLETED_AUTHORIZED_FOR_PH08"

        with self.assertRaises(PermissionError) as ctx:
            certify_ph07_phase_exit(result)
        self.assertIn("PH07_EXIT_BLOCKED", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
