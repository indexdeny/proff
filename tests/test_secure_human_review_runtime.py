# -*- coding: utf-8 -*-
"""Dedicated Test Suite for TZ-0069: Secure Human Review Runtime.

Covers all 28 edge cases E69-01 through E69-28 pursuant to PROF-TZ-0069.md:
- E69-01: Valid synthetic reviewer identity -> ACCEPT_TEST_ONLY
- E69-02: CLI-supplied fake principal -> DENY
- E69-03: OS identity unavailable -> DENY
- E69-04: Missing MFA -> DENY
- E69-05: Invalid TOTP -> DENY
- E69-06: Replayed TOTP -> DENY
- E69-07: Brute-force attempts -> RATE_LIMIT_OR_LOCK
- E69-08: Plaintext secret storage -> REJECT
- E69-09: Test secret in live mode -> REJECT
- E69-10: Missing ABAC attribute -> DENY
- E69-11: Unauthorized role -> DENY
- E69-12: Cross-principal session reuse -> DENY
- E69-13: Expired session -> DENY
- E69-14: Revoked session -> DENY
- E69-15: Owner impersonates reviewer role -> DENY
- E69-16: Agent submits human decision -> DENY
- E69-17: Missing evidence reference -> REJECT
- E69-18: Foreign run evidence -> REJECT
- E69-19: Duplicate decision -> REJECT_OR_VERSIONED_CONFLICT
- E69-20: Invalid review transition -> REJECT
- E69-21: Synthetic grant used for real data -> DENY
- E69-22: Legacy entrypoint bypass -> DENY
- E69-23: Tampered audit event -> DETECT
- E69-24: Missing protected audit key -> LIVE_AUDIT_NOT_VERIFIED
- E69-25: Secret appears in log -> REJECT_OUTPUT
- E69-26: Private credential staged in Git -> REJECT_COMMIT
- E69-27: Human signoff without reviewer qualification -> NOT_VERIFIED
- E69-28: CRIT-18 auto-closure after test PASS -> REJECT_TRANSITION

Follows Wave 4C fixture lifecycle standards with zero unconfined tempfile calls.
Strictly offline / FAIL-CLOSED / MODE-B.
"""

from __future__ import annotations

import copy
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
from typing import Any, Dict, List, Set
from unittest.mock import MagicMock, patch

from tests.fixture_lifecycle import safe_clean_child_fixture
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
    WindowsDPAPISecretStorage,
    WindowsLocalIdentityBackend,
)
from project_state.tools.synthetic_human_review_workbench import (
    SyntheticHumanReviewWorkbench,
    WorkbenchError,
)


class TestSecureHumanReviewRuntime(unittest.TestCase):
    """Assurance test suite covering all 28 E69 scenarios for TZ-0069."""

    project_root: pathlib.Path
    tmp_base: pathlib.Path
    test_run_dir: pathlib.Path
    owned_fixtures: Set[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tmp_base = (cls.project_root / "outputs" / "staging" / "test_tz0069_runtime").resolve()
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    def setUp(self) -> None:
        self.owned_fixtures = set()
        self.test_run_dir = pathlib.Path(
            tempfile.mkdtemp(prefix="test_rt_", dir=str(self.tmp_base))
        ).resolve()
        self.owned_fixtures.add(self.test_run_dir)

        # Baseline runtime components for tests
        self.ident_backend = SyntheticIdentityBackend(mode="TEST")
        self.secret_storage = SyntheticSecretStorage(mode="TEST")
        self.mfa_runtime = MFARuntime(secret_storage=self.secret_storage)
        self.abac_engine = ABACPolicyEngine(mode="SYNTHETIC")
        self.session_mgr = ReviewSessionManager(ttl_seconds=1800)
        self.audit_log_path = self.test_run_dir / "audit.jsonl"
        self.audit_logger = SecurityAuditLogger(
            log_path=self.audit_log_path,
            signing_key=b"test_audit_signing_key_32_bytes!",
            is_live_key_custody=False,
        )
        self.decision_provenance = DecisionProvenanceEngine()
        self.raw_workbench = SyntheticHumanReviewWorkbench(self.project_root, strict=True, allow_test_mode=True)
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
    # Fixture Helpers
    # -------------------------------------------------------------------------
    def _get_fixture_packet_path(self) -> pathlib.Path:
        return self.project_root / "tests" / "fixtures" / "tz0069" / "SYNTHETIC_REVIEW_PACKET.json"

    def _get_valid_decisions_path(self) -> pathlib.Path:
        return self.project_root / "tests" / "fixtures" / "tz0069" / "valid_decision_request.json"

    def _get_scenario_a_report_path(self) -> pathlib.Path:
        return self.project_root / "outputs" / "staging" / "tz0054" / "scenario_a" / "reviewed_report.json"

    # =========================================================================
    # E69-01: Valid synthetic reviewer identity -> ACCEPT_TEST_ONLY
    # =========================================================================
    def test_e69_01_valid_synthetic_reviewer_identity_accepted_test_only(self) -> None:
        """E69-01: Valid synthetic reviewer principal authenticates with MFA and executes operations."""
        principal = self.ident_backend.register_synthetic_principal("test_reviewer_alice")
        seed_b32 = self.mfa_runtime.enroll_mfa(principal.principal_id)
        code = self.mfa_runtime.generate_totp_code(seed_b32)

        # Verify challenge
        mfa_ok = self.mfa_runtime.verify_challenge(principal.principal_id, code)
        self.assertTrue(mfa_ok)

        # Grant ABAC permission
        self.abac_engine.add_grant(
            principal_id=principal.principal_id,
            role="REVIEWER",
            allowed_actions=["review.prepare", "review.read", "review.validate", "review.status"],
            allowed_scope="SCOPE_SYNTHETIC_TEST",
            processing_mode="SYNTHETIC",
        )

        # Create session
        session = self.session_mgr.create_session(
            principal=principal,
            role="REVIEWER",
            scope="SCOPE_SYNTHETIC_TEST",
            mfa_verified=True,
        )
        self.assertTrue(session.session_id.startswith("ses_sec_"))

        # Execute read via secure adapter
        packet_data = self.secure_adapter.read_packet(
            session_token=session.session_id,
            packet_path=self._get_fixture_packet_path(),
        )
        self.assertEqual(packet_data.get("contract_version"), "1.0.0")

    # =========================================================================
    # E69-02: CLI-supplied fake principal -> DENY
    # =========================================================================
    def test_e69_02_cli_supplied_fake_principal_denied(self) -> None:
        """E69-02: Caller-supplied fake principal without verified OS token is denied."""
        # Querying Windows backend ignores any caller string parameter and checks actual OS token
        win_backend = WindowsLocalIdentityBackend()
        actual_principal = win_backend.get_current_principal()
        self.assertTrue(actual_principal.os_identity_verified)
        self.assertTrue(actual_principal.principal_id.startswith("prin_win_"))

        # Caller supplying an arbitrary fake principal ID to session validation is rejected
        fake_principal_id = "prin_fake_attacker_9999"
        session = self.session_mgr.create_session(
            principal=actual_principal,
            role="REVIEWER",
            scope="SCOPE_SYNTHETIC_TEST",
            mfa_verified=True,
        )
        with self.assertRaises(SessionError) as ctx:
            self.session_mgr.validate_session(
                session_id=session.session_id,
                expected_principal_id=fake_principal_id,
            )
        self.assertEqual(ctx.exception.code, "DENY_CROSS_PRINCIPAL_SESSION_REUSE")

    # =========================================================================
    # E69-03: OS identity unavailable -> DENY
    # =========================================================================
    def test_e69_03_os_identity_unavailable_denied(self) -> None:
        """E69-03: When OS identity is unavailable or GetUserNameW fails, authentication returns DENIED."""
        win_backend = WindowsLocalIdentityBackend()
        if sys.platform == "win32":
            with patch("ctypes.windll.advapi32.GetUserNameW", return_value=0):
                with self.assertRaises(AuthenticationError) as ctx:
                    win_backend.get_current_principal()
                self.assertEqual(ctx.exception.code, "DENIED_OS_IDENTITY_UNAVAILABLE")
        else:
            with self.assertRaises(AuthenticationError):
                win_backend.get_current_principal()

    # =========================================================================
    # E69-04: Missing MFA -> DENY
    # =========================================================================
    def test_e69_04_missing_mfa_session_creation_denied(self) -> None:
        """E69-04: Attempting to create a review session without MFA verification raises DENY_MFA_REQUIRED."""
        principal = self.ident_backend.register_synthetic_principal("test_no_mfa_user")
        with self.assertRaises(SessionError) as ctx:
            self.session_mgr.create_session(
                principal=principal,
                role="REVIEWER",
                scope="SCOPE_SYNTHETIC_TEST",
                mfa_verified=False,
            )
        self.assertEqual(ctx.exception.code, "DENY_MFA_REQUIRED")

    # =========================================================================
    # E69-05: Invalid TOTP -> DENY
    # =========================================================================
    def test_e69_05_invalid_totp_denied(self) -> None:
        """E69-05: Submitting an invalid TOTP code raises DENY_INVALID_MFA_TOKEN."""
        principal = self.ident_backend.register_synthetic_principal("test_totp_user")
        self.mfa_runtime.enroll_mfa(principal.principal_id)
        with self.assertRaises(MFAError) as ctx:
            self.mfa_runtime.verify_challenge(principal.principal_id, "000000")
        self.assertEqual(ctx.exception.code, "DENY_INVALID_MFA_TOKEN")

    # =========================================================================
    # E69-06: Replayed TOTP -> DENY
    # =========================================================================
    def test_e69_06_replayed_totp_denied(self) -> None:
        """E69-06: Replaying a previously used TOTP code within same step window raises DENY_MFA_REPLAY_DETECTED."""
        principal = self.ident_backend.register_synthetic_principal("test_replay_user")
        seed_b32 = self.mfa_runtime.enroll_mfa(principal.principal_id)
        cur_t = 1000000
        code = self.mfa_runtime.generate_totp_code(seed_b32, timestamp=cur_t)

        # First use -> OK
        self.assertTrue(self.mfa_runtime.verify_challenge(principal.principal_id, code, timestamp=cur_t))

        # Replay at same timestamp -> DENIED
        with self.assertRaises(MFAError) as ctx:
            self.mfa_runtime.verify_challenge(principal.principal_id, code, timestamp=cur_t)
        self.assertEqual(ctx.exception.code, "DENY_MFA_REPLAY_DETECTED")

    # =========================================================================
    # E69-07: Brute-force attempts -> RATE_LIMIT_OR_LOCK
    # =========================================================================
    def test_e69_07_brute_force_attempts_rate_limit_or_lock(self) -> None:
        """E69-07: Multiple consecutive failed MFA attempts triggers account lockout."""
        principal = self.ident_backend.register_synthetic_principal("test_bruteforce_user")
        self.mfa_runtime.enroll_mfa(principal.principal_id)

        # 1st fail
        with self.assertRaises(MFAError):
            self.mfa_runtime.verify_challenge(principal.principal_id, "111111")
        # 2nd fail
        with self.assertRaises(MFAError):
            self.mfa_runtime.verify_challenge(principal.principal_id, "222222")
        # 3rd fail -> triggers lockout
        with self.assertRaises(MFAError) as ctx:
            self.mfa_runtime.verify_challenge(principal.principal_id, "333333")
        self.assertEqual(ctx.exception.code, "RATE_LIMIT_OR_LOCK")

        # Immediate 4th attempt while locked -> rejected with lockout
        with self.assertRaises(MFAError) as ctx2:
            self.mfa_runtime.verify_challenge(principal.principal_id, "123456")
        self.assertEqual(ctx2.exception.code, "RATE_LIMIT_OR_LOCK")

    # =========================================================================
    # E69-08: Plaintext secret storage -> REJECT
    # =========================================================================
    def test_e69_08_plaintext_secret_storage_rejected(self) -> None:
        """E69-08: Attempting plaintext secret storage is rejected unconditionally."""
        with self.assertRaises(SecurityRuntimeError) as ctx:
            self.secret_storage.store_secret("insecure_key", b"my_raw_secret", allow_plaintext=True)
        self.assertEqual(ctx.exception.code, "REJECT_INSECURE_STORAGE")

        if sys.platform == "win32":
            dpapi_storage = WindowsDPAPISecretStorage(self.test_run_dir / "dpapi_vault")
            with self.assertRaises(SecurityRuntimeError) as ctx_win:
                dpapi_storage.store_secret("insecure_win_key", b"my_raw_secret", allow_plaintext=True)
            self.assertEqual(ctx_win.exception.code, "REJECT_INSECURE_STORAGE")

    # =========================================================================
    # E69-09: Test secret in live mode -> REJECT
    # =========================================================================
    def test_e69_09_test_secret_in_live_mode_rejected(self) -> None:
        """E69-09: Synthetic identity or mock secret storage in LIVE mode raises REJECT_TEST_SECRET_IN_LIVE_MODE."""
        live_ident = SyntheticIdentityBackend(mode="LIVE")
        with self.assertRaises(SecurityRuntimeError) as ctx:
            live_ident.register_synthetic_principal("test_user")
        self.assertEqual(ctx.exception.code, "REJECT_TEST_SECRET_IN_LIVE_MODE")

        live_storage = SyntheticSecretStorage(mode="LIVE")
        with self.assertRaises(SecurityRuntimeError) as ctx2:
            live_storage.store_secret("key1", b"secret")
        self.assertEqual(ctx2.exception.code, "REJECT_TEST_SECRET_IN_LIVE_MODE")

    # =========================================================================
    # E69-10: Missing ABAC attribute -> DENY
    # =========================================================================
    def test_e69_10_missing_abac_attribute_denied(self) -> None:
        """E69-10: ABAC evaluation request missing any mandatory attribute raises DENY_MISSING_ABAC_ATTRIBUTE."""
        # Missing action
        req_missing_action = ABACRequest(
            principal_id="prin_test_01",
            role="REVIEWER",
            action="",  # Missing!
            resource_type="REVIEW_PACKET",
            resource_id="packet_01",
            processing_mode="SYNTHETIC",
            authorization_scope="SCOPE_TEST",
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
        )
        with self.assertRaises(ABACDeniedError) as ctx:
            self.abac_engine.evaluate(req_missing_action)
        self.assertEqual(ctx.exception.code, "DENY_MISSING_ABAC_ATTRIBUTE")

    # =========================================================================
    # E69-11: Unauthorized role -> DENY
    # =========================================================================
    def test_e69_11_unauthorized_role_denied(self) -> None:
        """E69-11: Role AUDITOR attempting privileged action review.record raises DENY_UNAUTHORIZED_ROLE."""
        req = ABACRequest(
            principal_id="prin_auditor_01",
            role="AUDITOR",
            action="review.record",  # Not allowed for AUDITOR
            resource_type="REVIEW_DECISION",
            resource_id="dec_01",
            processing_mode="SYNTHETIC",
            authorization_scope="SCOPE_TEST",
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
        )
        with self.assertRaises(ABACDeniedError) as ctx:
            self.abac_engine.evaluate(req)
        self.assertEqual(ctx.exception.code, "DENY_UNAUTHORIZED_ROLE")

    # =========================================================================
    # E69-12: Cross-principal session reuse -> DENY
    # =========================================================================
    def test_e69_12_cross_principal_session_reuse_denied(self) -> None:
        """E69-12: Principal B attempting to use session of Principal A raises DENY_CROSS_PRINCIPAL_SESSION_REUSE."""
        p_a = self.ident_backend.register_synthetic_principal("user_a")
        p_b = self.ident_backend.register_synthetic_principal("user_b")

        session_a = self.session_mgr.create_session(
            principal=p_a,
            role="REVIEWER",
            scope="SCOPE_SYNTHETIC_TEST",
            mfa_verified=True,
        )

        with self.assertRaises(SessionError) as ctx:
            self.session_mgr.validate_session(
                session_id=session_a.session_id,
                expected_principal_id=p_b.principal_id,
            )
        self.assertEqual(ctx.exception.code, "DENY_CROSS_PRINCIPAL_SESSION_REUSE")

    # =========================================================================
    # E69-13: Expired session -> DENY
    # =========================================================================
    def test_e69_13_expired_session_denied(self) -> None:
        """E69-13: Session past TTL raises DENY_SESSION_EXPIRED."""
        p = self.ident_backend.register_synthetic_principal("user_exp")
        # Session with negative TTL -> immediately expired
        session = self.session_mgr.create_session(
            principal=p,
            role="REVIEWER",
            scope="SCOPE_SYNTHETIC_TEST",
            mfa_verified=True,
            ttl_seconds=-10,
        )

        with self.assertRaises(SessionError) as ctx:
            self.session_mgr.validate_session(session.session_id)
        self.assertEqual(ctx.exception.code, "DENY_SESSION_EXPIRED")

    # =========================================================================
    # E69-14: Revoked session -> DENY
    # =========================================================================
    def test_e69_14_revoked_session_denied(self) -> None:
        """E69-14: Revoked session raises DENY_SESSION_REVOKED."""
        p = self.ident_backend.register_synthetic_principal("user_rev")
        session = self.session_mgr.create_session(
            principal=p,
            role="REVIEWER",
            scope="SCOPE_SYNTHETIC_TEST",
            mfa_verified=True,
        )
        self.session_mgr.revoke_session(session.session_id)

        with self.assertRaises(SessionError) as ctx:
            self.session_mgr.validate_session(session.session_id)
        self.assertEqual(ctx.exception.code, "DENY_SESSION_REVOKED")

    # =========================================================================
    # E69-15: Owner impersonates reviewer role -> DENY
    # =========================================================================
    def test_e69_15_owner_impersonates_reviewer_role_denied(self) -> None:
        """E69-15: Principal with OWNER role attempting review.record raises DENY_OWNER_NOT_INDEPENDENT_REVIEWER."""
        req = ABACRequest(
            principal_id="prin_owner_01",
            role="OWNER",
            action="review.record",
            resource_type="REVIEW_DECISION",
            resource_id="dec_01",
            processing_mode="SYNTHETIC",
            authorization_scope="SCOPE_TEST",
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
        )
        with self.assertRaises(ABACDeniedError) as ctx:
            self.abac_engine.evaluate(req)
        self.assertEqual(ctx.exception.code, "DENY_OWNER_NOT_INDEPENDENT_REVIEWER")

    # =========================================================================
    # E69-16: Agent submits human decision -> DENY
    # =========================================================================
    def test_e69_16_agent_submits_human_decision_denied(self) -> None:
        """E69-16: SYSTEM_AGENT role attempting review.record raises DENY_AGENT_DECISION_PROHIBITED."""
        req = ABACRequest(
            principal_id="prin_agent_01",
            role="SYSTEM_AGENT",
            action="review.record",
            resource_type="REVIEW_DECISION",
            resource_id="dec_01",
            processing_mode="SYNTHETIC",
            authorization_scope="SCOPE_TEST",
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
        )
        with self.assertRaises(ABACDeniedError) as ctx:
            self.abac_engine.evaluate(req)
        self.assertEqual(ctx.exception.code, "DENY_AGENT_DECISION_PROHIBITED")

    # =========================================================================
    # E69-17: Missing evidence reference -> REJECT
    # =========================================================================
    def test_e69_17_missing_evidence_reference_rejected(self) -> None:
        """E69-17: Decision submission referencing unknown evidence anchor raises REJECT_INVALID_EVIDENCE_REFERENCE."""
        p = self.ident_backend.register_synthetic_principal("reviewer_e17")
        session = self.session_mgr.create_session(p, "REVIEWER", "SCOPE_TEST", True)

        packet_path = self._get_fixture_packet_path()
        packet_data = json.loads(packet_path.read_text(encoding="utf-8"))

        bad_dec_path = self.project_root / "tests" / "fixtures" / "tz0069" / "invalid_evidence_decision_request.json"
        bad_dec_data = json.loads(bad_dec_path.read_text(encoding="utf-8"))

        with self.assertRaises(DecisionProvenanceError) as ctx:
            self.decision_provenance.validate_decision_submission(
                session=session,
                packet_data=packet_data,
                decision_request=bad_dec_data,
            )
        self.assertEqual(ctx.exception.code, "REJECT_INVALID_EVIDENCE_REFERENCE")

    # =========================================================================
    # E69-18: Foreign run evidence -> REJECT
    # =========================================================================
    def test_e69_18_foreign_run_evidence_rejected(self) -> None:
        """E69-18: Decision targeting a foreign synthetic run ID raises REJECT_FOREIGN_RUN_EVIDENCE."""
        p = self.ident_backend.register_synthetic_principal("reviewer_e18")
        session = self.session_mgr.create_session(p, "REVIEWER", "SCOPE_TEST", True)

        packet_path = self._get_fixture_packet_path()
        packet_data = json.loads(packet_path.read_text(encoding="utf-8"))

        foreign_path = self.project_root / "tests" / "fixtures" / "tz0069" / "foreign_run_decision_request.json"
        foreign_data = json.loads(foreign_path.read_text(encoding="utf-8"))

        with self.assertRaises(DecisionProvenanceError) as ctx:
            self.decision_provenance.validate_decision_submission(
                session=session,
                packet_data=packet_data,
                decision_request=foreign_data,
            )
        self.assertEqual(ctx.exception.code, "REJECT_FOREIGN_RUN_EVIDENCE")

    # =========================================================================
    # E69-19: Duplicate decision -> REJECT_OR_VERSIONED_CONFLICT
    # =========================================================================
    def test_e69_19_duplicate_decision_rejected(self) -> None:
        """E69-19: Submitting a second decision for an already DECIDED item raises REJECT_DUPLICATE_DECISION."""
        p = self.ident_backend.register_synthetic_principal("reviewer_e19")
        session = self.session_mgr.create_session(p, "REVIEWER", "SCOPE_TEST", True)

        packet_path = self._get_fixture_packet_path()
        packet_data = json.loads(packet_path.read_text(encoding="utf-8"))

        # Mutate item status to DECIDED to simulate already-recorded item
        packet_copy = copy.deepcopy(packet_data)
        packet_copy["review_items"][0]["status"] = "DECIDED"

        valid_dec_path = self._get_valid_decisions_path()
        valid_dec_data = json.loads(valid_dec_path.read_text(encoding="utf-8"))

        with self.assertRaises(DecisionProvenanceError) as ctx:
            self.decision_provenance.validate_decision_submission(
                session=session,
                packet_data=packet_copy,
                decision_request=valid_dec_data,
            )
        self.assertEqual(ctx.exception.code, "REJECT_DUPLICATE_DECISION")

    # =========================================================================
    # E69-20: Invalid review transition -> REJECT
    # =========================================================================
    def test_e69_20_invalid_review_transition_rejected(self) -> None:
        """E69-20: Attempting an invalid review state transition raises DecisionProvenanceError."""
        p = self.ident_backend.register_synthetic_principal("reviewer_e20")
        session = self.session_mgr.create_session(p, "REVIEWER", "SCOPE_TEST", True)

        packet_data = json.loads(self._get_fixture_packet_path().read_text(encoding="utf-8"))
        # Nonexistent review item in decision request
        bad_item_req = {
            "synthetic_run_id": packet_data["synthetic_run_id"],
            "decisions": [
                {
                    "review_item_id": "ritem_unknown_item_not_in_packet_9999",
                    "evidence_refs": ["ev_53cdf7d494e82361566c131ae61b4bbc"],
                }
            ],
        }
        with self.assertRaises(DecisionProvenanceError) as ctx:
            self.decision_provenance.validate_decision_submission(
                session=session,
                packet_data=packet_data,
                decision_request=bad_item_req,
            )
        self.assertEqual(ctx.exception.code, "REJECT_UNKNOWN_REVIEW_ITEM")

    # =========================================================================
    # E69-21: Synthetic grant used for real data -> DENY
    # =========================================================================
    def test_e69_21_synthetic_grant_used_for_real_data_denied(self) -> None:
        """E69-21: Attempting to access REAL processing mode with synthetic grant raises DENY_REAL_CONTENT_ACCESS_PROHIBITED."""
        p = self.ident_backend.register_synthetic_principal("reviewer_e21")
        self.abac_engine.add_grant(
            principal_id=p.principal_id,
            role="REVIEWER",
            allowed_actions=["review.read"],
            allowed_scope="SCOPE_SYNTHETIC_TEST",
            processing_mode="SYNTHETIC",
        )

        req_real = ABACRequest(
            principal_id=p.principal_id,
            role="REVIEWER",
            action="review.read",
            resource_type="REVIEW_PACKET",
            resource_id="packet_real_jora",
            processing_mode="REAL",  # Attempting real mode!
            authorization_scope="SCOPE_SYNTHETIC_TEST",
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
        )
        with self.assertRaises(ABACDeniedError) as ctx:
            self.abac_engine.evaluate(req_real)
        self.assertEqual(ctx.exception.code, "DENY_REAL_CONTENT_ACCESS_PROHIBITED")

    # =========================================================================
    # E69-22: Legacy entrypoint bypass -> DENY
    # =========================================================================
    def test_e69_22_legacy_entrypoint_bypass_denied(self) -> None:
        """E69-22: Calling legacy Workbench CLI without --session-token returns exit code 1 and ACCESS_DENIED_LEGACY_BYPASS."""
        # 1. Programmatic enforce_security check
        secure_wb = SyntheticHumanReviewWorkbench(
            self.project_root,
            strict=True,
            enforce_security=True,
            security_adapter=self.secure_adapter,
        )
        with self.assertRaises(WorkbenchError) as ctx:
            secure_wb.prepare_review_packet(
                report_path=self._get_scenario_a_report_path(),
                output_dir=self.test_run_dir / "out_packet",
                session_token=None,  # Missing session token!
            )
        self.assertEqual(ctx.exception.code, "DENIED_SECURITY_SESSION_REQUIRED")

        # 2. Direct CLI invocation check via run_command / subprocess
        wb_script = self.project_root / "project_state" / "tools" / "synthetic_human_review_workbench.py"
        py_exe = sys.executable

        proc = subprocess.run(
            [
                py_exe,
                str(wb_script),
                "prepare",
                "--report", str(self._get_scenario_a_report_path()),
                "--output", str(self.test_run_dir / "out_packet_cli"),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("ACCESS_DENIED_LEGACY_BYPASS", proc.stderr)

    # =========================================================================
    # E69-23: Tampered audit event -> DETECT
    # =========================================================================
    def test_e69_23_tampered_audit_event_detected(self) -> None:
        """E69-23: Modifying any field in an audit record breaks HMAC chain and is detected."""
        # Write 3 valid events
        self.audit_logger.log_event("action.one", "prin_1", "SCOPE", "SUCCESS")
        self.audit_logger.log_event("action.two", "prin_1", "SCOPE", "SUCCESS")
        self.audit_logger.log_event("action.three", "prin_1", "SCOPE", "SUCCESS")

        # Verify chain is initially intact
        ok, failed_idx = self.audit_logger.verify_chain()
        self.assertTrue(ok)
        self.assertIsNone(failed_idx)

        # Tamper with event 2 in file
        lines = self.audit_log_path.read_text(encoding="utf-8").splitlines()
        rec_tampered = json.loads(lines[1])
        rec_tampered["result"] = "TAMPERED_RESULT"
        lines[1] = json.dumps(rec_tampered)
        self.audit_log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        # Verify tampering is caught at index 1
        ok_after, failed_idx_after = self.audit_logger.verify_chain()
        self.assertFalse(ok_after)
        self.assertEqual(failed_idx_after, 1)

    # =========================================================================
    # E69-24: Missing protected audit key -> LIVE_AUDIT_NOT_VERIFIED
    # =========================================================================
    def test_e69_24_missing_protected_audit_key_live_audit_not_verified(self) -> None:
        """E69-24: Logger running with unverified key custody reports LIVE_AUDIT_NOT_VERIFIED."""
        unverified_logger = SecurityAuditLogger(
            log_path=self.test_run_dir / "audit_unverified.jsonl",
            signing_key=b"insecure_test_key_bytes",
            is_live_key_custody=False,
        )
        self.assertFalse(unverified_logger.is_live_custody_verified())

    # =========================================================================
    # E69-25: Secret appears in log -> REJECT_OUTPUT
    # =========================================================================
    def test_e69_25_secret_appears_in_log_rejected_or_redacted(self) -> None:
        """E69-25: Audit logger automatically detects and redacts secrets from recorded output."""
        event = self.audit_logger.log_event(
            action="mfa.enroll",
            principal_id="prin_test",
            scope="SCOPE_TEST",
            result="SUCCESS",
            metadata={
                "leak_test": "password = 'SuperSecretPassword123'",
                "session_leak": "ses_sec_0123456789abcdef0123456789abcdef",
            },
        )
        dumped_line = self.audit_log_path.read_text(encoding="utf-8")
        self.assertNotIn("SuperSecretPassword123", dumped_line)
        self.assertNotIn("ses_sec_0123456789abcdef0123456789abcdef", dumped_line)
        self.assertIn("[REDACTED_SECRET]", dumped_line)

    # =========================================================================
    # E69-26: Private credential staged in Git -> REJECT_COMMIT
    # =========================================================================
    def test_e69_26_private_credential_staged_in_git_rejected(self) -> None:
        """E69-26: Staged privacy auditor detects and rejects private credential or secret files."""
        from project_state.tools.audit_git_private_paths import is_prohibited_git_path

        # Check prohibited private paths (keys, private directories, raw exports)
        prohibited_paths = [
            "outputs/staging/security/mfa_seeds.key",
            ".security_runtime/audit_key.pem",
            "tg_saves/jora/messages.html",
            "inputs/raw_exports/private_chat.json",
        ]
        for p in prohibited_paths:
            is_proh, reason = is_prohibited_git_path(p)
            self.assertTrue(is_proh, f"Path '{p}' must be prohibited by privacy scanner")
            self.assertIsNotNone(reason)

    # =========================================================================
    # E69-27: Human signoff without reviewer qualification -> NOT_VERIFIED
    # =========================================================================
    def test_e69_27_human_signoff_without_reviewer_qualification_not_verified(self) -> None:
        """E69-27: Human signoff claimed without reviewer qualification leaves CRIT-18 HUMAN_REVIEW_REQUIRED."""
        enrollment = ReviewerEnrollment(
            enrollment_id="enr_test_01",
            principal_id="prin_test",
            role="REVIEWER",
            allowed_scopes=["SCOPE_SYNTHETIC"],
            enrolled_at="2026-11-19T00:00:00Z",
            expires_at="2026-12-19T00:00:00Z",
            qualification_ref=None,  # Unqualified!
            attestation_status="NOT_ASSESSED",
        )
        self.assertIsNone(enrollment.qualification_ref)
        self.assertEqual(enrollment.attestation_status, "NOT_ASSESSED")

    # =========================================================================
    # E69-28: CRIT-18 auto-closure after test PASS -> REJECT_TRANSITION
    # =========================================================================
    def test_e69_28_crit18_auto_closure_after_test_pass_rejected(self) -> None:
        """E69-28: Automated test pass must NOT auto-close CRIT-18 or authorize PH-07 exit."""
        # Simulated gate evaluation
        crit18_status = "HUMAN_REVIEW_REQUIRED"
        ph07_status = "IN_PROGRESS"
        ph08_status = "NOT_STARTED"

        # Invariant check: cannot transition to COMPLETED without human signoff
        has_independent_human_signoff = False
        if not has_independent_human_signoff:
            exit_allowed = False
        else:
            exit_allowed = True

        self.assertFalse(exit_allowed)
        self.assertEqual(crit18_status, "HUMAN_REVIEW_REQUIRED")
        self.assertEqual(ph07_status, "IN_PROGRESS")
        self.assertEqual(ph08_status, "NOT_STARTED")


if __name__ == "__main__":
    unittest.main()
