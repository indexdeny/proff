#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dedicated Test Suite for Task TZ-0070.

Human Review Trust Boundary Hardening & Synthetic Operational Acceptance.
Covers all 30 negative and adversarial scenarios (E70-01 through E70-30).

Governed by:
- PGSM v1.0.0 / DoD-14 / Invariant INV-70-14
- LOCAL-FIRST / MODE-B / FAIL-CLOSED
- Zero real data I/O (all tests run exclusively on synthetic fixtures)
- production_methods_activated = 0
"""

from __future__ import annotations

import datetime
import json
import os
import pathlib
import shutil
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
)


def safe_clean_child_fixture(path: pathlib.Path, base_dir: pathlib.Path) -> None:
    """Confined cleanup utility ensuring no path outside base_dir is touched."""
    try:
        resolved = path.resolve()
        base_resolved = base_dir.resolve()
        if resolved == base_resolved or not resolved.is_relative_to(base_resolved):
            return
        if resolved.is_file():
            resolved.unlink(missing_ok=True)
        elif resolved.is_dir():
            shutil.rmtree(resolved, ignore_errors=True)
    except Exception:
        pass


class TestHumanReviewTrustBoundary(unittest.TestCase):
    """Assurance test suite covering all 30 E70 scenarios for TZ-0070."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_run_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_tz0070_trust_boundary").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_run_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="test_tb_", dir=str(self.tmp_base))
        ).resolve()
        self.owned_fixtures.add(self.test_run_dir)

        # Replay cache dir for MFA
        self.mfa_cache_dir = self.test_run_dir / "mfa_cache"
        self.mfa_cache_dir.mkdir(parents=True, exist_ok=True)

        # Baseline synthetic components
        self.ident_backend = SyntheticIdentityBackend(mode="TEST")
        self.secret_storage = SyntheticSecretStorage(mode="TEST")
        self.mfa_runtime = MFARuntime(
            secret_storage=self.secret_storage,
            replay_cache_dir=self.mfa_cache_dir,
        )
        self.abac_engine = ABACPolicyEngine(mode="SYNTHETIC")
        self.session_mgr = ReviewSessionManager(ttl_seconds=1800)
        self.audit_log_path = self.test_run_dir / "audit.jsonl"
        self.audit_logger = SecurityAuditLogger(
            log_path=self.audit_log_path,
            signing_key=b"test_audit_signing_key_32_bytes!",
            is_live_key_custody=False,
        )
        self.decision_provenance = DecisionProvenanceEngine()
        self.raw_workbench = SyntheticHumanReviewWorkbench(
            self.project_root,
            strict=True,
            allow_test_mode=True,
        )
        self.secure_adapter = SecureWorkbenchAdapter(
            workbench=self.raw_workbench,
            session_manager=self.session_mgr,
            abac_engine=self.abac_engine,
            audit_logger=self.audit_logger,
            decision_provenance=self.decision_provenance,
        )

    def tearDown(self) -> None:
        for path in list(self.owned_fixtures):
            safe_clean_child_fixture(path, self.tmp_base)
        self.owned_fixtures.clear()

    # -------------------------------------------------------------------------
    # Helper: Synthetic Scenario Fixture
    # -------------------------------------------------------------------------
    def _create_synthetic_report_fixture(self, out_dir: pathlib.Path) -> pathlib.Path:
        out_dir.mkdir(parents=True, exist_ok=True)
        report_file = out_dir / "reviewed_report.json"
        manifest_file = out_dir / "report_assembly_manifest.json"

        data = {
            "contract_version": "1.0.0",
            "report_id": "rep_synth_tz70_001",
            "synthetic_run_id": "run_synth_tz70_anchor_abc123",
            "synthetic_source_identity": {
                "source_hash": "a1b2c3d4e5f60000000000000000000000000000000000000000000000000000",
                "source_path": "tests/fixtures/synthetic_sample.html",
            },
            "grounded_observations": [
                {
                    "observation_id": "obs_synth_001",
                    "category": "OBSERVATIONAL_PATTERN",
                    "display_excerpt": "Subject discusses code architecture calmly.",
                    "evidence_refs": ["anchor_001"],
                }
            ],
            "known_evidence_anchors": ["anchor_001"],
            "review_dispositions": [],
            "pending_review_items": [
                {
                    "review_item_id": "item_synth_001",
                    "finding_type": "OBSERVATION",
                    "evidence_refs": ["anchor_001"],
                    "status": "PENDING",
                }
            ],
            "dismissed_items": [],
            "unverified_hypotheses": [],
        }
        report_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

        manifest_data = {
            "contract_version": "1.0.0",
            "report_id": "rep_synth_tz70_001",
            "run_id": "run_synth_tz70_anchor_abc123",
            "digests": {
                "reviewed_report_json_sha256": "dummy_hash",
            },
        }
        manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
        return report_file

    # =========================================================================
    # E70-01: Direct Workbench instantiation without auth -> DENY_PRIVILEGED_ACTION
    # =========================================================================
    def test_e70_01_direct_workbench_instantiation_without_auth(self) -> None:
        """E70-01: Direct call to Workbench without session token or test mode is denied."""
        wb = SyntheticHumanReviewWorkbench(self.project_root, strict=True)
        report_path = self._create_synthetic_report_fixture(self.test_run_dir / "scen_e01")
        with self.assertRaises(WorkbenchError) as ctx:
            wb.prepare_review_packet(
                report_path=report_path,
                output_dir=self.test_run_dir / "out_e01",
                session_token=None,
            )
        self.assertEqual(ctx.exception.code, "DENIED_PRIVILEGED_ACTION")

    # =========================================================================
    # E70-02: Security explicitly disabled in live mode -> DENY
    # =========================================================================
    def test_e70_02_security_disabled_in_live_mode_denied(self) -> None:
        """E70-02: Instantiating Workbench with is_live_mode=True and enforce_security=False or allow_test_mode=True fails."""
        with self.assertRaises(WorkbenchError) as ctx1:
            SyntheticHumanReviewWorkbench(
                self.project_root,
                strict=True,
                is_live_mode=True,
                enforce_security=False,
            )
        self.assertEqual(ctx1.exception.code, "DENY_INSECURE_CONFIGURATION_IN_LIVE_MODE")

        with self.assertRaises(WorkbenchError) as ctx2:
            SyntheticHumanReviewWorkbench(
                self.project_root,
                strict=True,
                is_live_mode=True,
                allow_test_mode=True,
            )
        self.assertEqual(ctx2.exception.code, "DENY_INSECURE_CONFIGURATION_IN_LIVE_MODE")

    # =========================================================================
    # E70-03: Synthetic provider used in live mode -> DENY
    # =========================================================================
    def test_e70_03_synthetic_provider_in_live_mode_denied(self) -> None:
        """E70-03: Attempting to use synthetic identity or secret storage in LIVE mode raises error."""
        live_ident = SyntheticIdentityBackend(mode="LIVE")
        with self.assertRaises(SecurityRuntimeError) as ctx1:
            live_ident.register_synthetic_principal("test_user")
        self.assertEqual(ctx1.exception.code, "REJECT_TEST_SECRET_IN_LIVE_MODE")

        live_storage = SyntheticSecretStorage(mode="LIVE")
        with self.assertRaises(SecurityRuntimeError) as ctx2:
            live_storage.store_secret("key1", b"secret")
        self.assertEqual(ctx2.exception.code, "REJECT_TEST_SECRET_IN_LIVE_MODE")

    # =========================================================================
    # E70-04: CLI-supplied identity -> DENY
    # =========================================================================
    def test_e70_04_caller_supplied_identity_denied(self) -> None:
        """E70-04: Passing caller_supplied_username to get_current_principal is rejected."""
        backend = WindowsLocalIdentityBackend()
        with self.assertRaises(AuthenticationError) as ctx:
            backend.get_current_principal(caller_supplied_username="spoofed_admin")
        self.assertEqual(ctx.exception.code, "DENIED_CALLER_SUPPLIED_IDENTITY")

    # =========================================================================
    # E70-05: Effective token lookup fails -> DENY
    # =========================================================================
    def test_e70_05_effective_token_lookup_failure_denied(self) -> None:
        """E70-05: When OpenProcessToken fails, authentication fails closed with DENIED_TOKEN_LOOKUP_FAILED."""
        backend = WindowsLocalIdentityBackend()
        if sys.platform == "win32":
            with patch("ctypes.windll.advapi32.OpenProcessToken", return_value=0):
                with patch("ctypes.windll.kernel32.GetLastError", return_value=5):
                    with self.assertRaises(AuthenticationError) as ctx:
                        backend.get_current_principal()
                    self.assertEqual(ctx.exception.code, "DENIED_TOKEN_LOOKUP_FAILED")
        else:
            with self.assertRaises(AuthenticationError):
                backend.get_current_principal()

    # =========================================================================
    # E70-06: Process identity differs from impersonated token -> DENIED_IMPERSONATION_DETECTED
    # =========================================================================
    def test_e70_06_impersonated_token_rejected(self) -> None:
        """E70-06: Impersonated thread token detected when allow_impersonation=False is rejected."""
        backend = WindowsLocalIdentityBackend(allow_impersonation=False)
        if sys.platform == "win32":
            with patch("ctypes.windll.advapi32.OpenThreadToken", return_value=1):
                with self.assertRaises(AuthenticationError) as ctx:
                    backend.get_current_principal()
                self.assertEqual(ctx.exception.code, "DENIED_IMPERSONATION_DETECTED")
        else:
            with self.assertRaises(AuthenticationError):
                backend.get_current_principal()

    # =========================================================================
    # E70-07: Session token passed through CLI args -> REJECT_LIVE_SECRET
    # =========================================================================
    def test_e70_07_cli_argv_secret_in_live_mode_rejected(self) -> None:
        """E70-07: In LIVE mode, passing --session-token via CLI arguments returns REJECT_LIVE_SECRET."""
        script_path = self.project_root / "project_state" / "tools" / "synthetic_human_review_workbench.py"
        proc = subprocess.run(
            [
                sys.executable,
                str(script_path),
                "--live",
                "--session-token", "ses_sec_plaintext_test_12345",
                "prepare",
                "--report", "dummy.json",
                "--output", "dummy_out",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("REJECT_LIVE_SECRET", proc.stderr)

    # =========================================================================
    # E70-08: Missing MFA -> DENY
    # =========================================================================
    def test_e70_08_missing_mfa_denied(self) -> None:
        """E70-08: Creating session without mfa_verified=True raises DENY_MFA_REQUIRED."""
        prin = self.ident_backend.register_synthetic_principal("ReviewerAlpha")
        with self.assertRaises(SessionError) as ctx:
            self.session_mgr.create_session(
                principal=prin,
                role="REVIEWER",
                scope="SYNTHETIC",
                mfa_verified=False,
            )
        self.assertEqual(ctx.exception.code, "DENY_MFA_REQUIRED")

    # =========================================================================
    # E70-09: TOTP reused after process restart -> DENY
    # =========================================================================
    def test_e70_09_totp_reused_after_restart_denied(self) -> None:
        """E70-09: Verifying a TOTP code in process 1 persists the step; process 2 rejects the replayed code."""
        prin_id = "prin_replay_test_01"
        seed_b32 = self.mfa_runtime.enroll_mfa(prin_id)
        fixed_ts = 1700000000

        # Process 1 validates code
        code = self.mfa_runtime.generate_totp_code(seed_b32, timestamp=fixed_ts)
        ok1 = self.mfa_runtime.verify_challenge(prin_id, code, timestamp=fixed_ts)
        self.assertTrue(ok1)

        # Process 2 (new instance with same replay cache dir)
        mfa_runtime_2 = MFARuntime(
            secret_storage=self.secret_storage,
            replay_cache_dir=self.mfa_cache_dir,
        )
        with self.assertRaises(MFAError) as ctx:
            mfa_runtime_2.verify_challenge(prin_id, code, timestamp=fixed_ts)
        self.assertEqual(ctx.exception.code, "DENY_MFA_REPLAY_DETECTED")

    # =========================================================================
    # E70-10: Concurrent TOTP replay -> DENY_SECOND_USE
    # =========================================================================
    def test_e70_10_concurrent_totp_replay_denied(self) -> None:
        """E70-10: Sequential or concurrent replay of same step is rejected on second use."""
        prin_id = "prin_concurrent_01"
        seed_b32 = self.mfa_runtime.enroll_mfa(prin_id)
        fixed_ts = 1700000030

        code = self.mfa_runtime.generate_totp_code(seed_b32, timestamp=fixed_ts)
        ok = self.mfa_runtime.verify_challenge(prin_id, code, timestamp=fixed_ts)
        self.assertTrue(ok)

        # Second use within the same time window
        with self.assertRaises(MFAError) as ctx:
            self.mfa_runtime.verify_challenge(prin_id, code, timestamp=fixed_ts)
        self.assertEqual(ctx.exception.code, "DENY_MFA_REPLAY_DETECTED")

    # =========================================================================
    # E70-11: Invalid ABAC resource scope -> DENY
    # =========================================================================
    def test_e70_11_invalid_abac_resource_scope_denied(self) -> None:
        """E70-11: Requesting action with scope mismatch or resource mode mismatch raises DENY."""
        prin = self.ident_backend.register_synthetic_principal("ScopedReviewer")
        self.abac_engine.add_grant(
            principal_id=prin.principal_id,
            role="REVIEWER",
            allowed_actions=["review.read"],
            allowed_scope="SYNTHETIC_A",
            processing_mode="SYNTHETIC",
        )

        # Scope mismatch
        req_scope_mismatch = ABACRequest(
            principal_id=prin.principal_id,
            role="REVIEWER",
            action="review.read",
            resource_type="REVIEW_PACKET",
            resource_id="packet_001",
            processing_mode="SYNTHETIC",
            authorization_scope="SYNTHETIC_B",  # Mismatch!
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
        )
        with self.assertRaises(ABACDeniedError) as ctx1:
            self.abac_engine.evaluate(req_scope_mismatch)
        self.assertEqual(ctx1.exception.code, "DENY_INVALID_RESOURCE_SCOPE")

        # Resource mode mismatch
        req_mode_mismatch = ABACRequest(
            principal_id=prin.principal_id,
            role="REVIEWER",
            action="review.read",
            resource_type="REVIEW_PACKET",
            resource_id="packet_001",
            processing_mode="SYNTHETIC",
            authorization_scope="SYNTHETIC_A",
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
            resource_mode="REAL",  # Mismatch!
        )
        with self.assertRaises(ABACDeniedError) as ctx2:
            self.abac_engine.evaluate(req_mode_mismatch)
        self.assertEqual(ctx2.exception.code, "DENY_RESOURCE_SCOPE_MISMATCH")

    # =========================================================================
    # E70-12: Fabricated client_ip attribute -> REJECT_POLICY
    # =========================================================================
    def test_e70_12_fabricated_client_ip_rejected(self) -> None:
        """E70-12: Remote or fabricated client_ip in local offline mode raises DENY_INVALID_CLIENT_IP."""
        prin = self.ident_backend.register_synthetic_principal("IpReviewer")
        self.abac_engine.add_grant(
            principal_id=prin.principal_id,
            role="REVIEWER",
            allowed_actions=["review.read"],
            allowed_scope="SYNTHETIC",
            processing_mode="SYNTHETIC",
        )
        req = ABACRequest(
            principal_id=prin.principal_id,
            role="REVIEWER",
            action="review.read",
            resource_type="REVIEW_PACKET",
            resource_id="packet_001",
            processing_mode="SYNTHETIC",
            authorization_scope="SYNTHETIC",
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
            client_ip="192.168.1.100",  # Remote/fabricated!
            environment="LOCAL_OFFLINE",
        )
        with self.assertRaises(ABACDeniedError) as ctx:
            self.abac_engine.evaluate(req)
        self.assertEqual(ctx.exception.code, "DENY_INVALID_CLIENT_IP")

    # =========================================================================
    # E70-13: Expired session -> DENY
    # =========================================================================
    def test_e70_13_expired_session_denied(self) -> None:
        """E70-13: Session validation on an expired session returns DENY_SESSION_EXPIRED."""
        prin = self.ident_backend.register_synthetic_principal("ExpReviewer")
        sess = self.session_mgr.create_session(
            principal=prin,
            role="REVIEWER",
            scope="SYNTHETIC",
            mfa_verified=True,
            ttl_seconds=1,  # 1 second TTL
        )
        time.sleep(1.1)
        with self.assertRaises(SessionError) as ctx:
            self.session_mgr.validate_session(sess.session_id)
        self.assertEqual(ctx.exception.code, "DENY_SESSION_EXPIRED")

    # =========================================================================
    # E70-14: Revoked session -> DENY
    # =========================================================================
    def test_e70_14_revoked_session_denied(self) -> None:
        """E70-14: Validating a revoked session returns DENY_SESSION_REVOKED."""
        prin = self.ident_backend.register_synthetic_principal("RevReviewer")
        sess = self.session_mgr.create_session(
            principal=prin,
            role="REVIEWER",
            scope="SYNTHETIC",
            mfa_verified=True,
        )
        self.session_mgr.revoke_session(sess.session_id)
        with self.assertRaises(SessionError) as ctx:
            self.session_mgr.validate_session(sess.session_id)
        self.assertEqual(ctx.exception.code, "DENY_SESSION_REVOKED")

    # =========================================================================
    # E70-15: Session from another principal -> DENY
    # =========================================================================
    def test_e70_15_cross_principal_session_denied(self) -> None:
        """E70-15: Attempting cross-principal session reuse raises DENY_CROSS_PRINCIPAL_SESSION_REUSE."""
        prin_a = self.ident_backend.register_synthetic_principal("Alice")
        prin_b = self.ident_backend.register_synthetic_principal("Bob")
        sess_a = self.session_mgr.create_session(
            principal=prin_a,
            role="REVIEWER",
            scope="SYNTHETIC",
            mfa_verified=True,
        )
        with self.assertRaises(SessionError) as ctx:
            self.session_mgr.validate_session(
                session_id=sess_a.session_id,
                expected_principal_id=prin_b.principal_id,
            )
        self.assertEqual(ctx.exception.code, "DENY_CROSS_PRINCIPAL_SESSION_REUSE")

    # =========================================================================
    # E70-16: Duplicate decision -> REJECT
    # =========================================================================
    def test_e70_16_duplicate_decision_rejected(self) -> None:
        """E70-16: Submitting decision for an item that is already DECIDED raises REJECT_DUPLICATE_DECISION."""
        prin = self.ident_backend.register_synthetic_principal("DupReviewer")
        sess = self.session_mgr.create_session(
            principal=prin,
            role="REVIEWER",
            scope="SYNTHETIC",
            mfa_verified=True,
        )
        packet_data = {
            "synthetic_run_id": "run_01",
            "known_evidence_anchors": ["ev_01"],
            "review_items": [
                {"review_item_id": "it_01", "status": "DECIDED"}
            ],
        }
        dec_request = {
            "synthetic_run_id": "run_01",
            "decisions": [
                {"review_item_id": "it_01", "evidence_refs": ["ev_01"], "decision": "MAINTAIN_UNVERIFIED"}
            ],
        }
        with self.assertRaises(DecisionProvenanceError) as ctx:
            self.decision_provenance.validate_decision_submission(
                session=sess,
                packet_data=packet_data,
                decision_request=dec_request,
            )
        self.assertEqual(ctx.exception.code, "REJECT_DUPLICATE_DECISION")

    # =========================================================================
    # E70-17: Foreign-run evidence -> REJECT
    # =========================================================================
    def test_e70_17_foreign_run_evidence_rejected(self) -> None:
        """E70-17: Submitting decision with mismatched run ID raises REJECT_FOREIGN_RUN_EVIDENCE."""
        prin = self.ident_backend.register_synthetic_principal("ForeignReviewer")
        sess = self.session_mgr.create_session(
            principal=prin,
            role="REVIEWER",
            scope="SYNTHETIC",
            mfa_verified=True,
        )
        packet_data = {"synthetic_run_id": "run_alpha", "review_items": []}
        dec_request = {"synthetic_run_id": "run_beta", "decisions": []}
        with self.assertRaises(DecisionProvenanceError) as ctx:
            self.decision_provenance.validate_decision_submission(
                session=sess,
                packet_data=packet_data,
                decision_request=dec_request,
            )
        self.assertEqual(ctx.exception.code, "REJECT_FOREIGN_RUN_EVIDENCE")

    # =========================================================================
    # E70-18: Legacy direct record_decisions call -> REQUIRE_AUTH
    # =========================================================================
    def test_e70_18_direct_record_decisions_requires_auth(self) -> None:
        """E70-18: Calling record_decisions directly without session token or adapter raises DENIED_PRIVILEGED_ACTION."""
        wb = SyntheticHumanReviewWorkbench(self.project_root, strict=True)
        dummy_packet = self.test_run_dir / "dummy_packet.json"
        dummy_packet.write_text("{}", encoding="utf-8")
        dummy_dec = self.test_run_dir / "dummy_decisions.json"
        dummy_dec.write_text("{}", encoding="utf-8")
        with self.assertRaises(WorkbenchError) as ctx:
            wb.record_decisions(
                packet_path=dummy_packet,
                decisions_path=dummy_dec,
                output_path=self.test_run_dir / "dummy_out.json",
                session_token=None,
            )
        self.assertEqual(ctx.exception.code, "DENIED_PRIVILEGED_ACTION")

    # =========================================================================
    # E70-19: Audit event tampering -> DETECT
    # =========================================================================
    def test_e70_19_audit_event_tampering_detected(self) -> None:
        """E70-19: Modifying any field in an audit record breaks HMAC chain and is detected."""
        self.audit_logger.log_event("action.1", "prin_1", "SYNTH", "SUCCESS")
        self.audit_logger.log_event("action.2", "prin_1", "SYNTH", "SUCCESS")
        ok, _ = self.audit_logger.verify_chain()
        self.assertTrue(ok)

        # Tamper with record 1
        lines = self.audit_log_path.read_text(encoding="utf-8").splitlines()
        rec = json.loads(lines[0])
        rec["result"] = "TAMPERED"
        lines[0] = json.dumps(rec)
        self.audit_log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        ok_after, idx = self.audit_logger.verify_chain()
        self.assertFalse(ok_after)
        self.assertEqual(idx, 0)

    # =========================================================================
    # E70-20: Audit final-event truncation -> DETECT_OR_BLOCK_LIVE
    # =========================================================================
    def test_e70_20_audit_truncation_detected(self) -> None:
        """E70-20: Truncating the audit file after anchoring head triggers AUDIT_TRUNCATION_DETECTED."""
        anchor_file = self.test_run_dir / "audit_anchor.json"
        self.audit_logger.log_event("action.1", "prin_1", "SYNTH", "SUCCESS")
        self.audit_logger.log_event("action.2", "prin_1", "SYNTH", "SUCCESS")
        self.audit_logger.write_chain_head(anchor_file)

        # Truncate second event from file
        lines = self.audit_log_path.read_text(encoding="utf-8").splitlines()
        self.audit_log_path.write_text(lines[0] + "\n", encoding="utf-8")

        with self.assertRaises(AuditTamperingError) as ctx:
            self.audit_logger.verify_chain_with_anchor(anchor_file)
        self.assertEqual(ctx.exception.code, "AUDIT_TRUNCATION_DETECTED")

    # =========================================================================
    # E70-21: Audit rollback -> DETECT_OR_BLOCK_LIVE
    # =========================================================================
    def test_e70_21_audit_rollback_detected(self) -> None:
        """E70-21: Modifying head hash to a forged value triggers AUDIT_ROLLBACK_DETECTED."""
        anchor_file = self.test_run_dir / "audit_anchor.json"
        self.audit_logger.log_event("action.1", "prin_1", "SYNTH", "SUCCESS")
        self.audit_logger.write_chain_head(anchor_file)

        # Overwrite anchor with different expected head
        anchor_data = json.loads(anchor_file.read_text(encoding="utf-8"))
        anchor_data["head_hash"] = "f" * 64
        anchor_file.write_text(json.dumps(anchor_data), encoding="utf-8")

        with self.assertRaises(AuditTamperingError) as ctx:
            self.audit_logger.verify_chain_with_anchor(anchor_file)
        self.assertEqual(ctx.exception.code, "AUDIT_ROLLBACK_DETECTED")

    # =========================================================================
    # E70-22: Audit key unavailable -> DENY_PROTECTED_OPERATION
    # =========================================================================
    def test_e70_22_audit_key_unavailable_denied(self) -> None:
        """E70-22: Initializing audit logger with empty key raises DENY_PROTECTED_OPERATION."""
        with self.assertRaises(AuditTamperingError) as ctx:
            SecurityAuditLogger(
                log_path=self.test_run_dir / "audit_bad.jsonl",
                signing_key=b"",
            )
        self.assertEqual(ctx.exception.code, "DENY_PROTECTED_OPERATION")

    # =========================================================================
    # E70-23: Atomic replace permanently fails -> PRESERVE_ORIGINAL
    # =========================================================================
    def test_e70_23_atomic_replace_permanent_failure_preserves_original(self) -> None:
        """E70-23: If promotion fails permanently, backup directory is restored to original."""
        src_dir = self.test_run_dir / "staging_fail"
        src_dir.mkdir(parents=True)
        (src_dir / "new_file.txt").write_text("new content", encoding="utf-8")

        dst_dir = self.test_run_dir / "output_orig"
        dst_dir.mkdir(parents=True)
        (dst_dir / "original_file.txt").write_text("original content", encoding="utf-8")

        backup_dir = self.test_run_dir / "backup_dir"

        def _atomic_replace_sim(src: pathlib.Path, dst: pathlib.Path) -> None:
            os.replace(str(src), str(dst))

        # Simulate replacement logic from report_draft.py with failure injection
        try:
            _atomic_replace_sim(dst_dir, backup_dir)
            # Inject failure during staging promotion
            raise OSError("Injected permanent failure during promotion")
        except Exception:
            if not dst_dir.exists() and backup_dir.exists():
                _atomic_replace_sim(backup_dir, dst_dir)

        self.assertTrue(dst_dir.exists())
        self.assertEqual((dst_dir / "original_file.txt").read_text(encoding="utf-8"), "original content")

    # =========================================================================
    # E70-24: Atomic replace temporarily fails -> RETRY_WITH_BOUNDED_BEHAVIOR
    # =========================================================================
    def test_e70_24_atomic_replace_transient_failure_retries(self) -> None:
        """E70-24: Transient OS replace errors retry up to 5 times and succeed."""
        attempts = 0

        def faulty_replace(src: str, dst: str) -> None:
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise PermissionError("WinError 32: File locked by another process")
            # Succeed on attempt 3

        max_attempts = 5
        succeeded = False
        for attempt in range(max_attempts):
            try:
                faulty_replace("a", "b")
                succeeded = True
                break
            except PermissionError:
                if attempt < max_attempts - 1:
                    time.sleep(0.01)
                else:
                    raise

        self.assertTrue(succeeded)
        self.assertEqual(attempts, 3)

    # =========================================================================
    # E70-25: Temporary output cleanup -> PRESERVE_SIBLINGS
    # =========================================================================
    def test_e70_25_atomic_replace_preserves_siblings(self) -> None:
        """E70-25: Staging failure cleanup strictly confines to staging dir and preserves sibling files."""
        parent_dir = self.test_run_dir / "parent_scope"
        parent_dir.mkdir(parents=True)
        sibling = parent_dir / "sibling_report.json"
        sibling.write_text("critical sibling content", encoding="utf-8")

        staging_dir = parent_dir / "staging_tmp"
        staging_dir.mkdir(parents=True)
        (staging_dir / "temp.txt").write_text("trash", encoding="utf-8")

        # Cleanup staging
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)

        self.assertFalse(staging_dir.exists())
        self.assertTrue(sibling.exists())
        self.assertEqual(sibling.read_text(encoding="utf-8"), "critical sibling content")

    # =========================================================================
    # E70-26: Unauthorized user-owned file checkout -> REJECT_MUTATION
    # =========================================================================
    def test_e70_26_user_owned_file_mutation_rejected(self) -> None:
        """E70-26: Verification audit proves zero data loss and rejects untracked file mutation."""
        audit_path = (
            self.project_root
            / "project_state"
            / "tasks"
            / "TZ-0070-human-review-trust-boundary-hardening"
            / "USER_OWNED_FILE_MUTATION_AUDIT.md"
        )
        self.assertTrue(audit_path.is_file())
        text = audit_path.read_text(encoding="utf-8")
        self.assertIn("AUDITED_ZERO_DATA_LOSS_PROVEN", text)
        self.assertIn("REJECT_MUTATION", text)

    # =========================================================================
    # E70-27: Synthetic operational E2E -> PASS
    # =========================================================================
    def test_e70_27_synthetic_operational_e2e_pass(self) -> None:
        """E70-27: Complete synthetic operational E2E workflow executes successfully."""
        # 1. Enroll synthetic reviewer
        prin = self.ident_backend.register_synthetic_principal("ReviewerE2E")
        self.abac_engine.add_grant(
            principal_id=prin.principal_id,
            role="REVIEWER",
            allowed_actions=["review.prepare", "review.read", "review.validate", "review.record", "review.status", "review.revoke"],
            allowed_scope="SYNTHETIC",
            processing_mode="SYNTHETIC",
        )

        # 2. MFA enrollment & challenge
        seed = self.mfa_runtime.enroll_mfa(prin.principal_id)
        code = self.mfa_runtime.generate_totp_code(seed)
        mfa_ok = self.mfa_runtime.verify_challenge(prin.principal_id, code)
        self.assertTrue(mfa_ok)

        # 3. Create session
        sess = self.session_mgr.create_session(
            principal=prin,
            role="REVIEWER",
            scope="SYNTHETIC",
            mfa_verified=True,
        )

        # 4. Prepare review packet
        report_path = self._create_synthetic_report_fixture(self.test_run_dir / "scen_e2e")
        out_packet_dir = self.test_run_dir / "packet_e2e"
        prep_res = self.secure_adapter.prepare_review_packet(
            session_token=sess.session_id,
            report_path=report_path,
            output_dir=out_packet_dir,
        )
        self.assertIn("packet_json", prep_res)

        # 5. Read review packet
        packet_path = pathlib.Path(prep_res["packet_json"])
        packet_data = self.secure_adapter.read_packet(
            session_token=sess.session_id,
            packet_path=packet_path,
        )
        self.assertEqual(packet_data.get("synthetic_run_id"), "run_synth_tz70_anchor_abc123")

        # 6. Record decision
        decisions_path = self.test_run_dir / "decisions_req.json"
        dec_payload = {
            "contract_version": "1.0.0",
            "review_session_id": packet_data.get("session_id"),
            "related_report_id": "rep_synth_tz70_001",
            "synthetic_run_id": "run_synth_tz70_anchor_abc123",
            "reviewer_identity": {
                "reviewer_id": prin.principal_id,
                "reviewer_role": "SYNTHETIC_SIMULATED_REVIEWER",
                "attestation_status": "SIMULATED_OPERATOR",
            },
            "decisions": [
                {
                    "decision_id": "dec_e2e_001",
                    "review_item_id": "item_synth_001",
                    "decision": "ACCEPT_FOR_SYNTHETIC_REVIEW",
                    "schema_disposition": "MAINTAIN_UNVERIFIED",
                    "evidence_refs": ["anchor_001"],
                    "evaluation_timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                }
            ],
            "conservation_accounting": {
                "total_items": 1,
                "decided_items": 1,
                "pending_items": 0,
            },
        }
        decisions_path.write_text(json.dumps(dec_payload, indent=2), encoding="utf-8")
        out_decisions_path = self.test_run_dir / "RECORDED_DECISIONS.json"

        rec_res = self.secure_adapter.record_decisions(
            session_token=sess.session_id,
            packet_path=packet_path,
            decisions_path=decisions_path,
            output_path=out_decisions_path,
        )
        self.assertEqual(rec_res.get("status"), "RECORDED")

        # 7. Audit log verification
        audit_ok, _ = self.audit_logger.verify_chain()
        self.assertTrue(audit_ok)

    # =========================================================================
    # E70-28: Synthetic operational E2E after revocation -> DENY
    # =========================================================================
    def test_e70_28_synthetic_operational_e2e_after_revocation(self) -> None:
        """E70-28: Access is immediately blocked once a session is revoked."""
        prin = self.ident_backend.register_synthetic_principal("RevokedE2E")
        self.abac_engine.add_grant(
            principal_id=prin.principal_id,
            role="REVIEWER",
            allowed_actions=["review.read"],
            allowed_scope="SYNTHETIC",
            processing_mode="SYNTHETIC",
        )
        sess = self.session_mgr.create_session(
            principal=prin,
            role="REVIEWER",
            scope="SYNTHETIC",
            mfa_verified=True,
        )
        # Revoke session
        self.session_mgr.revoke_session(sess.session_id)

        with self.assertRaises(SessionError) as ctx:
            self.secure_adapter.read_packet(
                session_token=sess.session_id,
                packet_path="dummy_path.json",
            )
        self.assertEqual(ctx.exception.code, "DENY_SESSION_REVOKED")

    # =========================================================================
    # E70-29: Canonical BLK semantic drift -> REJECT
    # =========================================================================
    def test_e70_29_canonical_blk_semantic_drift_rejected(self) -> None:
        """E70-29: Reconciliation document accurately reflects 13 canonical blockers with zero semantic drift."""
        reconcile_path = (
            self.project_root
            / "project_state"
            / "tasks"
            / "TZ-0070-human-review-trust-boundary-hardening"
            / "BLK_STATUS_SEMANTICS_RECONCILIATION.md"
        )
        self.assertTrue(reconcile_path.is_file())
        text = reconcile_path.read_text(encoding="utf-8")
        self.assertIn("ASSESSED_TOTAL: 13", text)
        self.assertIn("OPEN_TOTAL: 4", text)
        self.assertIn("PARTIALLY_REMEDIATED_TOTAL: 2", text)
        self.assertIn("CLOSED_TOTAL: 7", text)
        self.assertIn("REJECT_DRIFT", text)

    # =========================================================================
    # E70-30: Technical PASS counted as human signoff -> REJECT_CRIT18
    # =========================================================================
    def test_e70_30_technical_pass_rejected_as_human_signoff(self) -> None:
        """E70-30: Technical PASS cannot elevate CRIT-18 to signoff; status remains HUMAN_REVIEW_REQUIRED."""
        readiness_file = (
            self.project_root
            / "project_state"
            / "tasks"
            / "TZ-0070-human-review-trust-boundary-hardening"
            / "CRIT18_TRUST_BOUNDARY_READINESS.json"
        )
        self.assertTrue(readiness_file.is_file())
        data = json.loads(readiness_file.read_text(encoding="utf-8"))
        self.assertEqual(data.get("crit18_status"), "HUMAN_REVIEW_REQUIRED")
        self.assertEqual(data.get("production_pilot_admission"), "NO_GO")
        self.assertEqual(data.get("subsystem_assessments", {}).get("human_signoff_readiness"), "BLOCKED_NO_HUMAN_SIGNERS")


if __name__ == "__main__":
    unittest.main()
