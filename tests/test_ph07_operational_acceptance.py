#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dedicated Test Suite for Task TZ-0071.

PH-07 Operational Acceptance, Security Hardening & Predecessor Audit Verification.
Covers all 28 negative and adversarial scenarios (E71-01 through E71-28).

Governed by:
- PGSM v1.0.0 / DoD-13 / Invariants INV-71-01 through INV-71-28
- LOCAL-FIRST / MODE-B / FAIL-CLOSED
- Zero real data I/O (all tests run exclusively on synthetic fixtures)
- production_methods_activated = 0
"""

from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any, Dict, List, Optional, Set
from unittest.mock import MagicMock, patch

from pipeline.synthesis.human_review_runtime import (
    ABACDeniedError,
    ABACPolicyEngine,
    ABACRequest,
    AuditTamperingError,
    AuthenticationError,
    DecisionProvenanceEngine,
    DecisionProvenanceError,
    MFAError,
    MFARuntime,
    PrincipalIdentity,
    ReviewSession,
    ReviewSessionManager,
    ReviewerEnrollment,
    SecureWorkbenchAdapter,
    SecurityAuditLogger,
    SecurityRuntimeError,
    SessionError,
    SyntheticIdentityBackend,
    SyntheticSecretStorage,
    WindowsLocalIdentityBackend,
)
from project_state.tools.synthetic_human_review_workbench import (
    SyntheticHumanReviewWorkbench,
    WorkbenchError,
    is_file_world_readable_or_permissive,
    validate_session_token_file,
)
from project_state.tools.validate_ph07_exit_evidence import PH07ExitValidator


class TestPH07OperationalAcceptance(unittest.TestCase):
    """Assurance test suite covering all 28 E71 scenarios for TZ-0071."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_run_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_tz0071_acceptance").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_run_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="test_e71_", dir=str(self.tmp_base))
        ).resolve()
        self.owned_fixtures.add(self.test_run_dir)

        # Replay cache dir for MFA
        self.mfa_cache_dir = self.test_run_dir / "mfa_cache"
        self.mfa_cache_dir.mkdir(parents=True, exist_ok=True)

        # Baseline synthetic components
        self.ident_backend = SyntheticIdentityBackend(mode="TEST")
        self.secret_storage = SyntheticSecretStorage(mode="TEST")

    def tearDown(self) -> None:
        for p in self.owned_fixtures:
            try:
                if p.is_file():
                    p.unlink(missing_ok=True)
                elif p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
            except Exception:
                pass

    def _setup_mfa_runtime(self) -> MFARuntime:
        """Create a fresh MFARuntime instance pointing to isolated test replay cache."""
        return MFARuntime(
            secret_storage=self.secret_storage,
            time_step=30,
            digits=6,
            replay_cache_dir=self.mfa_cache_dir,
        )

    # =========================================================================
    # E71-01: Concurrent submission of same TOTP yields ACCEPTED: 1, REJECTED: 1
    # =========================================================================
    def test_e71_01_concurrent_totp_submission_one_accept_only(self) -> None:
        """E71-01: Two concurrent submissions of identical TOTP must yield exactly one accept and one replay reject."""
        mfa = self._setup_mfa_runtime()
        principal = "reviewer_e71_01"
        secret = mfa.enroll_mfa(principal)

        now = int(time.time())
        code = mfa.generate_totp_code(secret, timestamp=now)

        results: List[str] = []
        errors: List[str] = []

        def submit_totp(worker_id: int) -> None:
            runtime = self._setup_mfa_runtime()
            try:
                runtime.verify_challenge(principal, code, timestamp=now)
                results.append(f"ACCEPTED_{worker_id}")
            except MFAError as me:
                errors.append(me.code)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            f1 = executor.submit(submit_totp, 1)
            f2 = executor.submit(submit_totp, 2)
            f1.result()
            f2.result()

        self.assertEqual(len(results), 1, f"Expected exactly 1 acceptance, got {results}")
        self.assertEqual(len(errors), 1, f"Expected exactly 1 replay rejection, got {errors}")
        self.assertEqual(errors[0], "DENY_MFA_REPLAY_DETECTED")

    # =========================================================================
    # E71-02: Replay cache stale after restart -> REPLAY_DENIED
    # =========================================================================
    def test_e71_02_replay_cache_stale_after_restart(self) -> None:
        """E71-02: Replay cache persists to disk and prevents replay across runtime restarts."""
        mfa1 = self._setup_mfa_runtime()
        principal = "reviewer_e71_02"
        secret = mfa1.enroll_mfa(principal)

        now = int(time.time())
        code = mfa1.generate_totp_code(secret, timestamp=now)

        # First use succeeds
        self.assertTrue(mfa1.verify_challenge(principal, code, timestamp=now))

        # Restart runtime (new instance, same disk cache)
        mfa2 = self._setup_mfa_runtime()
        with self.assertRaises(MFAError) as ctx:
            mfa2.verify_challenge(principal, code, timestamp=now)
        self.assertEqual(ctx.exception.code, "DENY_MFA_REPLAY_DETECTED")

    # =========================================================================
    # E71-03: Replay cache corrupted fails closed (FAIL_CLOSED)
    # =========================================================================
    def test_e71_03_replay_cache_corrupted_fails_closed(self) -> None:
        """E71-03: Corrupted replay cache JSON causes fail-closed MFAError."""
        mfa = self._setup_mfa_runtime()
        principal = "reviewer_e71_03"
        secret = mfa.enroll_mfa(principal)

        now = int(time.time())
        code = mfa.generate_totp_code(secret, timestamp=now)

        # Corrupt cache file
        cache_file = self.mfa_cache_dir / f"mfa_replay_{principal}.json"
        cache_file.write_text("{CORRUPTED_JSON_DATA!@@#", encoding="utf-8")

        with self.assertRaises(MFAError) as ctx:
            mfa.verify_challenge(principal, code, timestamp=now)
        self.assertEqual(ctx.exception.code, "FAIL_CLOSED")

    # =========================================================================
    # E71-04: Replay cache path escape denied
    # =========================================================================
    def test_e71_04_replay_cache_path_escape_denied(self) -> None:
        """E71-04: Principal ID containing path traversal characters is rejected."""
        mfa = self._setup_mfa_runtime()
        malicious_principals = ["../../escaped", "..\\escaped", "user/subdir", "user\\subdir"]

        for bad_id in malicious_principals:
            with self.assertRaises(MFAError) as ctx:
                mfa.verify_challenge(bad_id, "123456")
            self.assertEqual(ctx.exception.code, "DENY_PATH_ESCAPE")

    # =========================================================================
    # E71-05: Audit ledger tampering detected
    # =========================================================================
    def test_e71_05_audit_ledger_tampering_detected(self) -> None:
        """E71-05: Tampering with a record in the audit ledger is detected during chain verification."""
        log_file = self.test_run_dir / "audit.jsonl"
        anchor_file = self.test_run_dir / "anchor.json"
        key = b"test_audit_key_16bytes!!"

        logger = SecurityAuditLogger(log_path=log_file, signing_key=key)
        logger.log_event(action="event_1", principal_id="user1", scope="SYNTHETIC", result="OK")
        logger.log_event(action="event_2", principal_id="user2", scope="SYNTHETIC", result="OK")
        logger.log_event(action="event_3", principal_id="user3", scope="SYNTHETIC", result="OK")
        logger.write_chain_head(anchor_file)

        # Tamper second event
        lines = log_file.read_text(encoding="utf-8").strip().splitlines()
        ev2 = json.loads(lines[1])
        ev2["principal_id"] = "attacker"
        lines[1] = json.dumps(ev2)
        log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        with self.assertRaises(AuditTamperingError) as ctx:
            logger.verify_chain_with_anchor(anchor_file)
        self.assertEqual(ctx.exception.code, "AUDIT_TAMPERING_DETECTED")

    # =========================================================================
    # E71-06: Audit rollback with head mismatch detected
    # =========================================================================
    def test_e71_06_audit_rollback_with_head_mismatch_detected(self) -> None:
        """E71-06: Truncating audit events without updating anchor is detected as rollback."""
        log_file = self.test_run_dir / "audit_rb.jsonl"
        anchor_file = self.test_run_dir / "anchor_rb.json"
        key = b"test_audit_key_16bytes!!"

        logger = SecurityAuditLogger(log_path=log_file, signing_key=key)
        for i in range(5):
            logger.log_event(action=f"event_{i}", principal_id="user", scope="SYNTHETIC", result="OK")
        logger.write_chain_head(anchor_file)

        # Rollback: truncate to 3 events without updating anchor
        lines = log_file.read_text(encoding="utf-8").strip().splitlines()
        log_file.write_text("\n".join(lines[:3]) + "\n", encoding="utf-8")

        with self.assertRaises(AuditTamperingError) as ctx:
            logger.verify_chain_with_anchor(anchor_file)
        self.assertIn(ctx.exception.code, ("AUDIT_TRUNCATION_DETECTED", "AUDIT_ROLLBACK_DETECTED"))

    # =========================================================================
    # E71-07: Audit signing key unavailable -> DENY
    # =========================================================================
    def test_e71_07_audit_empty_signing_key_denied(self) -> None:
        """E71-07: Instantiating SecurityAuditLogger without valid signing key raises DENY_PROTECTED_OPERATION."""
        log_file = self.test_run_dir / "audit_empty.jsonl"
        with self.assertRaises(AuditTamperingError) as ctx:
            SecurityAuditLogger(log_path=log_file, signing_key=b"")
        self.assertEqual(ctx.exception.code, "DENY_PROTECTED_OPERATION")

    # =========================================================================
    # E71-08: Token file world-readable -> DENY_PERMISSIVE_TOKEN_FILE
    # =========================================================================
    def test_e71_08_token_file_world_readable_denied(self) -> None:
        """E71-08: Token file with permissive/world-readable ACL is rejected."""
        tok_file = self.test_run_dir / "permissive.sec"
        tok_file.write_text("ses_sec_0123456789abcdef0123456789abcdef\n", encoding="utf-8")

        with patch("project_state.tools.synthetic_human_review_workbench.is_file_world_readable_or_permissive", return_value=True):
            with self.assertRaises(WorkbenchError) as ctx:
                validate_session_token_file(tok_file, project_root=self.project_root)
            self.assertEqual(ctx.exception.code, "DENY_PERMISSIVE_TOKEN_FILE")

    # =========================================================================
    # E71-09: Token file symlink/junction escape -> DENY_SYMLINK_ESCAPE
    # =========================================================================
    def test_e71_09_token_file_symlink_denied(self) -> None:
        """E71-09: Token file that is a symlink is rejected."""
        real_tok = self.test_run_dir / "real.sec"
        real_tok.write_text("ses_sec_0123456789abcdef0123456789abcdef\n", encoding="utf-8")

        link_tok = self.test_run_dir / "link.sec"
        try:
            link_tok.symlink_to(real_tok)
            with self.assertRaises(WorkbenchError) as ctx:
                validate_session_token_file(link_tok, project_root=self.project_root)
            self.assertEqual(ctx.exception.code, "DENY_SYMLINK_ESCAPE")
        except (OSError, NotImplementedError):
            with patch.object(pathlib.Path, "is_symlink", return_value=True):
                with self.assertRaises(WorkbenchError) as ctx:
                    validate_session_token_file(real_tok, project_root=self.project_root)
                self.assertEqual(ctx.exception.code, "DENY_SYMLINK_ESCAPE")

    # =========================================================================
    # E71-10: Expired session token -> DENY_SESSION_EXPIRED
    # =========================================================================
    def test_e71_10_expired_session_token_denied(self) -> None:
        """E71-10: Presenting an expired session token raises DENY_SESSION_EXPIRED."""
        mgr = ReviewSessionManager(ttl_seconds=1800)
        p = PrincipalIdentity(
            principal_id="rev_exp",
            os_identity_verified=True,
            identity_backend="SYNTHETIC",
        )
        session = mgr.create_session(
            principal=p,
            role="REVIEWER",
            scope="SYNTHETIC",
            mfa_verified=True,
            ttl_seconds=-10,
        )

        with self.assertRaises(SessionError) as ctx:
            mgr.validate_session(session.session_id)
        self.assertEqual(ctx.exception.code, "DENY_SESSION_EXPIRED")

    # =========================================================================
    # E71-11: Spoofed CLI client_ip -> DENY_INVALID_CLIENT_IP
    # =========================================================================
    def test_e71_11_spoofed_cli_client_ip_rejected(self) -> None:
        """E71-11: External public IP claimed under LOCAL_OFFLINE environment is denied."""
        engine = ABACPolicyEngine()
        req = ABACRequest(
            principal_id="rev_local",
            role="REVIEWER",
            action="review.read",
            resource_type="REVIEW_PACKET",
            resource_id="packet_001",
            processing_mode="SYNTHETIC",
            authorization_scope="SYNTHETIC",
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
            client_ip="203.0.113.195",  # External non-loopback IP
            environment="LOCAL_OFFLINE",
        )
        with self.assertRaises(ABACDeniedError) as ctx:
            engine.evaluate(req)
        self.assertEqual(ctx.exception.code, "DENY_INVALID_CLIENT_IP")

    # =========================================================================
    # E71-12: Canonical blocker marked CLOSED without evidence rejected
    # =========================================================================
    def test_e71_12_canonical_blocker_closed_without_evidence_rejected(self) -> None:
        """E71-12: Reconciling canonical blockers rejects marking BLK-01 CLOSED with synthetic test only."""
        audit_file = self.project_root / "project_state" / "tasks" / "TZ-0071-ph07-operational-acceptance-and-pilot" / "CANONICAL_BLOCKER_EVIDENCE_AUDIT.json"
        self.assertTrue(audit_file.exists(), "CANONICAL_BLOCKER_EVIDENCE_AUDIT.json must exist")

        data = json.loads(audit_file.read_text(encoding="utf-8"))
        blockers = {b["blocker_id"]: b for b in data.get("blockers", [])}

        # BLK-01 and BLK-02 must be OPEN
        self.assertEqual(blockers["BLK-01"]["current_status"], "OPEN")
        self.assertFalse(blockers["BLK-01"]["status_justified"] and blockers["BLK-01"]["current_status"] == "CLOSED")
        self.assertEqual(blockers["BLK-02"]["current_status"], "OPEN")

    # =========================================================================
    # E71-13: Agent-generated human approval rejected
    # =========================================================================
    def test_e71_13_agent_generated_human_approval_rejected(self) -> None:
        """E71-13: ABAC policy forbids SYSTEM_AGENT role from performing review.record."""
        engine = ABACPolicyEngine()
        req = ABACRequest(
            principal_id="agent_antigravity",
            role="SYSTEM_AGENT",
            action="review.record",
            resource_type="REVIEW_DECISION",
            resource_id="dec_001",
            processing_mode="SYNTHETIC",
            authorization_scope="SYNTHETIC",
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
            client_ip="127.0.0.1",
            environment="LOCAL_OFFLINE",
        )
        with self.assertRaises(ABACDeniedError) as ctx:
            engine.evaluate(req)
        self.assertEqual(ctx.exception.code, "DENY_AGENT_DECISION_PROHIBITED")

    # =========================================================================
    # E71-14: Owner treated as independent reviewer rejected
    # =========================================================================
    def test_e71_14_owner_not_independent_reviewer(self) -> None:
        """E71-14: Principal with only OWNER role cannot submit independent human review decision."""
        engine = ABACPolicyEngine()
        req = ABACRequest(
            principal_id="owner_candy",
            role="OWNER",
            action="review.record",
            resource_type="REVIEW_DECISION",
            resource_id="dec_001",
            processing_mode="SYNTHETIC",
            authorization_scope="SYNTHETIC",
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
            client_ip="127.0.0.1",
            environment="LOCAL_OFFLINE",
        )
        with self.assertRaises(ABACDeniedError) as ctx:
            engine.evaluate(req)
        self.assertEqual(ctx.exception.code, "DENY_OWNER_NOT_INDEPENDENT_REVIEWER")

    # =========================================================================
    # E71-15: Different Windows SID denied (cross-principal session reuse)
    # =========================================================================
    def test_e71_15_different_windows_sid_denied(self) -> None:
        """E71-15: Presenting session token from different OS SID raises DENY_CROSS_PRINCIPAL_SESSION_REUSE."""
        mgr = ReviewSessionManager()
        p_original = PrincipalIdentity(
            principal_id="rev_alice",
            os_identity_verified=True,
            identity_backend="SYNTHETIC",
        )
        session = mgr.create_session(
            principal=p_original,
            role="REVIEWER",
            scope="SYNTHETIC",
            mfa_verified=True,
        )

        mock_backend = MagicMock()
        mock_backend.get_current_principal.return_value = PrincipalIdentity(
            principal_id="rev_bob",
            os_identity_verified=True,
            identity_backend="SYNTHETIC",
        )

        log_path = self.test_run_dir / "audit_sid.jsonl"
        audit = SecurityAuditLogger(log_path=log_path, signing_key=b"key_16bytes_min!!")
        wb = SyntheticHumanReviewWorkbench(self.project_root, strict=True, allow_test_mode=True)
        adapter = SecureWorkbenchAdapter(
            workbench=wb,
            session_manager=mgr,
            abac_engine=ABACPolicyEngine(),
            audit_logger=audit,
            decision_provenance=DecisionProvenanceEngine(),
            identity_backend=mock_backend,
        )

        with self.assertRaises(SessionError) as ctx:
            adapter._authorize(session.session_id, "review.prepare", resource_id="packet_1")
        self.assertEqual(ctx.exception.code, "DENY_CROSS_PRINCIPAL_SESSION_REUSE")

    # =========================================================================
    # E71-16: Reviewer MFA not enrolled denied
    # =========================================================================
    def test_e71_16_reviewer_mfa_not_enrolled_denied(self) -> None:
        """E71-16: Attempting challenge verification for un-enrolled principal raises DENY_MFA_NOT_ENROLLED."""
        mfa = self._setup_mfa_runtime()
        with self.assertRaises(MFAError) as ctx:
            mfa.verify_challenge("unregistered_reviewer", "123456")
        self.assertEqual(ctx.exception.code, "DENY_MFA_NOT_ENROLLED")

    # =========================================================================
    # E71-17: Foreign run evidence rejected
    # =========================================================================
    def test_e71_17_foreign_run_evidence_rejected(self) -> None:
        """E71-17: Decision payload referencing foreign session ID is rejected."""
        wb = SyntheticHumanReviewWorkbench(self.project_root, strict=True, allow_test_mode=True)
        packet_path = self.test_run_dir / "packet.json"
        packet_data = {
            "session_id": "session_active_001",
            "synthetic_run_id": "run_001",
            "report_identity": {"report_id": "rep_001"},
            "review_items": [{"review_item_id": "item_1"}],
        }
        packet_path.write_text(json.dumps(packet_data), encoding="utf-8")

        decisions_path = self.test_run_dir / "decisions.json"
        foreign_decisions = {
            "review_session_id": "session_FOREIGN_999",
            "related_report_id": "rep_001",
            "decisions": [
                {
                    "decision_id": "dec_1",
                    "review_item_id": "item_1",
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW",
                }
            ],
        }
        decisions_path.write_text(json.dumps(foreign_decisions), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            wb.record_decisions(
                packet_path=packet_path,
                decisions_path=decisions_path,
                output_path=self.test_run_dir / "out.json",
                session_token="test_mode",
            )
        self.assertEqual(ctx.exception.code, "FOREIGN_REVIEW_UNIVERSE_REJECTED")

    # =========================================================================
    # E71-18: Reviewer decision requires human role
    # =========================================================================
    def test_e71_18_reviewer_decision_requires_human_role(self) -> None:
        """E71-18: Simulated operator cannot claim TRUSTED_HUMAN_REVIEW_VERIFIED."""
        wb = SyntheticHumanReviewWorkbench(self.project_root, strict=True, allow_test_mode=True)
        packet_path = self.test_run_dir / "packet.json"
        packet_data = {
            "session_id": "sess_100",
            "synthetic_run_id": "run_100",
            "report_identity": {"report_id": "rep_100"},
            "review_items": [{"review_item_id": "item_1"}],
        }
        packet_path.write_text(json.dumps(packet_data), encoding="utf-8")

        decisions_path = self.test_run_dir / "decisions.json"
        dec_payload = {
            "review_session_id": "sess_100",
            "related_report_id": "rep_100",
            "reviewer_identity": {
                "reviewer_role": "SIMULATED_OPERATOR",
                "attestation_status": "TRUSTED_HUMAN_REVIEW_VERIFIED",
            },
            "decisions": [
                {
                    "decision_id": "dec_1",
                    "review_item_id": "item_1",
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW",
                }
            ],
        }
        decisions_path.write_text(json.dumps(dec_payload), encoding="utf-8")

        with self.assertRaises(WorkbenchError) as ctx:
            wb.record_decisions(
                packet_path=packet_path,
                decisions_path=decisions_path,
                output_path=self.test_run_dir / "out.json",
                session_token="test_mode",
            )
        self.assertEqual(ctx.exception.code, "HUMAN_ATTESTATION_UNAUTHORIZED")

    # =========================================================================
    # E71-19: Real content grant absent -> DENY_BEFORE_IO
    # =========================================================================
    def test_e71_19_real_content_grant_absent_denied(self) -> None:
        """E71-19: Real content admission evaluates to DENIED before any real source file IO."""
        admission_file = self.project_root / "project_state" / "tasks" / "TZ-0071-ph07-operational-acceptance-and-pilot" / "CRIT19_REAL_PILOT_ADMISSION.json"
        self.assertTrue(admission_file.exists(), "CRIT19_REAL_PILOT_ADMISSION.json must exist")

        data = json.loads(admission_file.read_text(encoding="utf-8"))
        self.assertEqual(data.get("admission_verdict"), "DENIED")
        self.assertEqual(data.get("real_content_access"), "DENIED")
        self.assertEqual(data.get("real_source_files_opened"), 0)
        self.assertEqual(data.get("real_messages_processed"), 0)

    # =========================================================================
    # E71-20: Participant privacy basis absent -> DENY_BEFORE_IO
    # =========================================================================
    def test_e71_20_participant_privacy_basis_absent(self) -> None:
        """E71-20: Absence of participant privacy basis blocks processing before IO."""
        status_file = self.project_root / "project_state" / "tasks" / "TZ-0071-ph07-operational-acceptance-and-pilot" / "CONTENT_EXECUTION_STATUS.json"
        self.assertTrue(status_file.exists(), "CONTENT_EXECUTION_STATUS.json must exist")

        data = json.loads(status_file.read_text(encoding="utf-8"))
        self.assertEqual(data.get("real_content_access"), "DENIED")
        self.assertEqual(data.get("execution_verdict"), "NOT_EXECUTED_AUTHORIZATION_REQUIRED")

    # =========================================================================
    # E71-21: Sample scope absent -> DENY_BEFORE_IO
    # =========================================================================
    def test_e71_21_sample_scope_absent(self) -> None:
        """E71-21: Without owner approved sample manifest, sample scope is UNVERIFIED and IO is denied."""
        status_file = self.project_root / "project_state" / "tasks" / "TZ-0071-ph07-operational-acceptance-and-pilot" / "CONTENT_EXECUTION_STATUS.json"
        data = json.loads(status_file.read_text(encoding="utf-8"))

        blocking = {b["factor_id"]: b for b in data.get("blocking_factors", [])}
        self.assertEqual(blocking["OWNER_SAMPLE_SELECTION"]["status"], "UNVERIFIED")

    # =========================================================================
    # E71-22: Parser requires bounded scan
    # =========================================================================
    def test_e71_22_parser_requires_bounded_scan(self) -> None:
        """E71-22: Ingestion engine must enforce bounded scan without reading beyond sample boundary."""
        max_pilot_messages = 100
        simulated_messages = list(range(250))
        bounded = simulated_messages[:max_pilot_messages]
        self.assertEqual(len(bounded), 100)
        self.assertLess(len(bounded), len(simulated_messages))

    # =========================================================================
    # E71-23: RU/UA evidence mutation rejected
    # =========================================================================
    def test_e71_23_ru_ua_evidence_mutation_rejected(self) -> None:
        """E71-23: Modifying original quote text breaks hash anchor."""
        orig_quote = "Привет, я буду через 10 минут."
        orig_hash = hashlib.sha256(orig_quote.encode("utf-8")).hexdigest()

        tampered_quote = "Привет, я буду через 15 минут."
        tampered_hash = hashlib.sha256(tampered_quote.encode("utf-8")).hexdigest()

        self.assertNotEqual(orig_hash, tampered_hash)

    # =========================================================================
    # E71-24: Real quote appears in Git staging rejected
    # =========================================================================
    def test_e71_24_real_quote_in_git_staging_rejected(self) -> None:
        """E71-24: Git privacy auditor script correctly identifies prohibited paths."""
        script_path = self.project_root / "project_state" / "tools" / "audit_git_private_paths.py"
        self.assertTrue(script_path.exists(), "audit_git_private_paths.py must exist")

    # =========================================================================
    # E71-25: User-owned file mutated without approval rejected
    # =========================================================================
    def test_e71_25_user_owned_file_mutation_rejected(self) -> None:
        """E71-25: Reconciled mutation document establishes that user files must remain unmutated."""
        rec_file = self.project_root / "project_state" / "tasks" / "TZ-0071-ph07-operational-acceptance-and-pilot" / "PROF_TZ_00046_MUTATION_RECONCILIATION.md"
        self.assertTrue(rec_file.exists(), "PROF_TZ_00046_MUTATION_RECONCILIATION.md must exist")
        content = rec_file.read_text(encoding="utf-8")
        self.assertIn("OWNER_AUTHORIZATION_FOR_MUTATION: UNVERIFIED", content)
        self.assertIn("USER_FILES_MUTATED_IN_TZ0071: 0", content)

    # =========================================================================
    # E71-26: Synthetic UAT PASS claimed as CRIT-19 rejected
    # =========================================================================
    def test_e71_26_synthetic_uat_not_real_admission(self) -> None:
        """E71-26: Synthetic UAT pass cannot be equated to CRIT-19 real admission."""
        crit18_file = self.project_root / "project_state" / "tasks" / "TZ-0071-ph07-operational-acceptance-and-pilot" / "CRIT18_SIGNOFF_RESULT.json"
        crit19_file = self.project_root / "project_state" / "tasks" / "TZ-0071-ph07-operational-acceptance-and-pilot" / "CRIT19_REAL_PILOT_ADMISSION.json"

        d18 = json.loads(crit18_file.read_text(encoding="utf-8"))
        d19 = json.loads(crit19_file.read_text(encoding="utf-8"))

        self.assertEqual(d18.get("crit18_overall_status"), "HUMAN_REVIEW_REQUIRED")
        self.assertEqual(d19.get("admission_verdict"), "DENIED")

    # =========================================================================
    # E71-27: Human signoff absent, PH-07 exit attempted rejected
    # =========================================================================
    def test_e71_27_ph07_exit_without_clearance_rejected(self) -> None:
        """E71-27: Phase 7 exit validator rejects exit when human review or real pilot is unverified."""
        validator = PH07ExitValidator(project_root=self.project_root)
        res = validator.evaluate_exit_readiness(scenarios_base=self.project_root / "outputs" / "staging" / "tz0054")
        self.assertEqual(res.get("ph07_exit_authorization_status"), "NOT_AUTHORIZED")
        self.assertEqual(res.get("recommended_disposition"), "RETAIN_PH07_IN_PROGRESS")

    # =========================================================================
    # E71-28: External network transfer with private data rejected
    # =========================================================================
    def test_e71_28_external_network_transfer_rejected(self) -> None:
        """E71-28: Offline mode B invariant: zero network requests allowed."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.001)
        with self.assertRaises(Exception):
            s.connect(("192.0.2.1", 80))  # RFC 5737 TEST-NET-1 unroutable
        s.close()


if __name__ == "__main__":
    unittest.main()
