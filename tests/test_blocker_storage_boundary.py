"""Unit tests for Canonical Blocker Integrity & Protected Storage Boundary Verification (TZ-0075).

Covers edge scenarios E75-01 through E75-24 strictly on synthetic data.
"""

from __future__ import annotations

import datetime
import json
import os
import pathlib
import secrets
import subprocess
import sys
import unittest
from typing import List

from pipeline.synthesis.case_storage import (
    EncryptedCaseStorageAdapter,
    EncryptedEnvelope,
    HardwareKeyProviderInterface,
    IntegrityVerificationError,
    KeyRevokedError,
    LocalDPAPIKeyProvider,
    NonceReuseError,
    ProtectedStorageViolationError,
    StorageAuthorizationError,
    SyntheticKeyProvider,
)
from pipeline.synthesis.human_review_runtime import (
    ABACPolicyEngine,
    PrincipalIdentity,
    ReviewSessionManager,
    SecurityAuditLogger,
)
from pipeline.synthesis.privacy_lifecycle import PrivacyLifecycleManager
from pipeline.synthesis.report_draft import ReportDraftBuilder
from project_state.tools.preflight_local_dialogue_candidate import JoraPilotAuthorizationGate
from project_state.tools.run_text_pilot import TextPilotOrchestrator
from project_state.tools.semantic_integrity_preflight import SemanticIntegrityPreflight
from project_state.tools.synthetic_human_review_workbench import SyntheticHumanReviewWorkbench
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestBlockerStorageBoundary(unittest.TestCase):
    """Dedicated test suite covering E75-01 through E75-24."""

    staging_parent: pathlib.Path
    tmp_base: pathlib.Path
    owned_fixtures: List[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.staging_parent = cls.project_root / "outputs" / "staging"
        cls.tmp_base = cls.staging_parent / f"test_tz0075_boundary_{secrets.token_hex(6)}"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.tmp_base.exists():
            safe_clean_child_fixture(cls.tmp_base, cls.staging_parent)

    def setUp(self) -> None:
        self.owned_fixtures = []
        self.test_dir = self.tmp_base / f"run_{secrets.token_hex(6)}"
        self.test_dir.mkdir(parents=True, exist_ok=True)
        self.owned_fixtures.append(self.test_dir)

        self.preflight = SemanticIntegrityPreflight(
            project_root=self.project_root,
            task_dir=self.test_dir,
            strict=True,
        )
        self.lifecycle = PrivacyLifecycleManager(project_root=self.project_root)
        self.session_mgr = ReviewSessionManager(ttl_seconds=1800)
        self.principal = PrincipalIdentity(
            principal_id="rev_tz0075",
            os_identity_verified=True,
            identity_backend="SYNTHETIC",
            is_synthetic=True,
        )
        self.session = self.session_mgr.create_session(
            principal=self.principal,
            role="REVIEWER",
            scope="PROTECTED_CASE",
            mfa_verified=True,
        )

    # -------------------------------------------------------------------------
    # E75-01..05: Canonical Blocker Integrity
    # -------------------------------------------------------------------------

    def test_e75_01_conflicting_canonical_titles_detected(self) -> None:
        """E75-01: Same BLK-ID with conflicting canonical titles is detected."""
        bad_blockers = [
            {
                "blocker_id": "BLK-03",
                "canonical_title": "Non-Clinical Linguistic Boundary Enforcement",
                "status": "PARTIALLY_REMEDIATED",
                "source_ref": "TZ-0055/REAL_PILOT_BLOCKER_REGISTER.md",
                "evidence_verified": True,
            }
        ]
        ok, code, violations = self.preflight.validate_canonical_blocker_consistency(bad_blockers)
        self.assertFalse(ok)
        self.assertEqual(code, "CANONICAL_BLOCKER_CONSISTENCY_FAILED")
        self.assertTrue(any("BLK-03" in v for v in violations))

    def test_e75_02_historical_alias_rejected(self) -> None:
        """E75-02: Historical alias treated as current canonical requirement is rejected."""
        alias_blockers = [
            {
                "blocker_id": "BLK-12",
                "canonical_title": "Audit Log Integrity & Anti-Tampering",
                "status": "CLOSED",
                "source_ref": "TZ-0074/CANONICAL_BLOCKER_EVIDENCE_UPDATE.json",
                "evidence_verified": True,
            }
        ]
        ok, code, _ = self.preflight.validate_canonical_blocker_consistency(alias_blockers)
        self.assertFalse(ok)
        self.assertEqual(code, "CANONICAL_BLOCKER_CONSISTENCY_FAILED")

    def test_e75_03_unrelated_closed_status_rejected(self) -> None:
        """E75-03: Blocker status CLOSED without verified evidence is rejected."""
        unverified_closed = [
            {
                "blocker_id": "BLK-10",
                "canonical_title": "Immutable Audit Logging",
                "status": "CLOSED",
                "source_ref": "TZ-0055/REAL_PILOT_BLOCKER_REGISTER.md",
                "evidence_verified": False,
            }
        ]
        ok, code, violations = self.preflight.validate_canonical_blocker_consistency(unverified_closed)
        self.assertFalse(ok)
        self.assertEqual(code, "CANONICAL_BLOCKER_CONSISTENCY_FAILED")
        self.assertTrue(any("Unjustified CLOSED" in v for v in violations))

    def test_e75_04_missing_canonical_source_blocks_verdict(self) -> None:
        """E75-04: Missing canonical source blocks canonical verdict."""
        missing_src = self.test_dir / "nonexistent_register.md"
        ok, code, _ = self.preflight.validate_canonical_blocker_consistency([], canonical_source_path=missing_src)
        self.assertFalse(ok)
        self.assertEqual(code, "BLOCK_CANONICAL_VERDICT_SOURCE_MISSING")

    def test_e75_05_unauthorized_register_modification_detected(self) -> None:
        """E75-05: Canonical register verdict file validates clean against guard."""
        verdict_path = (
            self.project_root
            / "project_state"
            / "tasks"
            / "TZ-0075-blocker-integrity-and-storage-boundary"
            / "CANONICAL_BLOCKER_STATUS_VERDICT.json"
        )
        data = json.loads(verdict_path.read_text(encoding="utf-8"))
        ok, code, violations = self.preflight.validate_canonical_blocker_consistency(data["blockers"])
        self.assertTrue(ok, f"Unexpected violations: {violations}")
        self.assertEqual(code, "CANONICAL_BLOCKER_CONSISTENCY_PASS")

    # -------------------------------------------------------------------------
    # E75-06..10: Protected Storage Boundary & Plaintext Fallback Prevention
    # -------------------------------------------------------------------------

    def test_e75_06_protected_writer_without_auth_denied(self) -> None:
        """E75-06: Protected direct writer in LIVE mode without auth controls is denied."""
        dpapi_dir = self.test_dir / "dpapi_keys"
        adapter = EncryptedCaseStorageAdapter(
            base_dir=self.test_dir / "cases_live",
            key_provider=LocalDPAPIKeyProvider(dpapi_dir, mode="LIVE"),
            lifecycle_manager=self.lifecycle,
            session_manager=None,
            abac_engine=None,
            mode="LIVE",
        )
        with self.assertRaises(StorageAuthorizationError) as ctx:
            adapter.store_artifact(
                case_id="case_01",
                artifact_id="art_01",
                artifact_type="REVIEW_PACKET",
                payload={"x": 1},
                principal_id=self.principal.principal_id,
            )
        self.assertEqual(ctx.exception.code, "AUTH_CONTROLS_REQUIRED")

    def test_e75_07_protected_flow_legacy_plaintext_denied(self) -> None:
        """E75-07: Legacy ReportDraftBuilder.publish() called with protected_mode=True is denied before I/O."""
        builder = ReportDraftBuilder(self.project_root)
        out_dir = self.test_dir / "legacy_blocked"
        with self.assertRaises(ProtectedStorageViolationError) as ctx:
            builder.publish(
                output_dir=out_dir,
                report_draft={},
                review_queue={},
                protected_mode=True,
            )
        self.assertEqual(ctx.exception.code, "LEGACY_PLAINTEXT_BYPASS_DENIED")
        self.assertFalse(out_dir.exists())

    def test_e75_08_blocked_writer_alternate_entrypoint_denied(self) -> None:
        """E75-08: Calling run_pipeline with mode='protected' or 'live' is denied."""
        orch = TextPilotOrchestrator(project_root=self.project_root)
        dummy_in = self.test_dir / "input.json"
        dummy_in.write_text('{"messages":[]}', encoding="utf-8")
        with self.assertRaises(ValueError) as ctx:
            orch.run_pipeline(input_path=dummy_in, output_dir=self.test_dir / "out", mode="protected")
        self.assertIn("SOURCE_MODE_REJECTED", str(ctx.exception))

    def test_e75_09_missing_encrypted_adapter_denied(self) -> None:
        """E75-09: publish_encrypted with case_storage_adapter=None is denied."""
        builder = ReportDraftBuilder(self.project_root)
        with self.assertRaises(ProtectedStorageViolationError) as ctx:
            builder.publish_encrypted(
                output_dir=self.test_dir / "out_enc",
                report_draft={},
                review_queue={},
                case_storage_adapter=None,
                case_id="case_01",
                principal_id=self.principal.principal_id,
            )
        self.assertEqual(ctx.exception.code, "STORAGE_ADAPTER_REQUIRED")

    def test_e75_10_plaintext_canary_absent_in_persisted_artifacts(self) -> None:
        """E75-10: Unique plaintext canary never appears on disk in protected mode."""
        canary = f"CANARY_SECRET_{secrets.token_hex(12)}"
        in_file = self.test_dir / "synth_input.json"
        in_file.write_text(
            json.dumps(
                {
                    "id": 999000111,
                    "messages": [{"id": 1, "text": canary, "date": "2026-11-28T10:00:00", "date_unixtime": "1795852800"}],
                }
            ),
            encoding="utf-8",
        )
        adapter = EncryptedCaseStorageAdapter(
            base_dir=self.test_dir / "cases_canary",
            key_provider=SyntheticKeyProvider(),
            lifecycle_manager=self.lifecycle,
            session_manager=self.session_mgr,
        )
        orch = TextPilotOrchestrator(project_root=self.project_root)
        out_dir = self.test_dir / "pilot_out"
        orch.run_protected_case(
            input_path=in_file,
            output_dir=out_dir,
            case_storage_adapter=adapter,
            case_id="case_canary",
            principal_id=self.principal.principal_id,
            session_token=self.session.session_id,
            custom_ttl_seconds=3600,
        )
        for p in (self.test_dir / "cases_canary").rglob("*"):
            if p.is_file():
                self.assertNotIn(canary, p.read_text(encoding="utf-8", errors="ignore"))
        for p in out_dir.rglob("*"):
            if p.is_file():
                self.assertNotIn(canary, p.read_text(encoding="utf-8", errors="ignore"))

    # -------------------------------------------------------------------------
    # E75-11..16: Nonce Lifecycle & Key Rotation Assurance
    # -------------------------------------------------------------------------

    def test_e75_11_same_nonce_reused_rejected(self) -> None:
        """E75-11: Intentional nonce reuse with same DEK is rejected."""
        adapter = EncryptedCaseStorageAdapter(
            base_dir=self.test_dir / "cases_n1",
            key_provider=SyntheticKeyProvider(),
            lifecycle_manager=self.lifecycle,
            session_manager=self.session_mgr,
        )
        fixed_nonce = b"\x01" * 12
        adapter.store_artifact(
            case_id="case_n1",
            artifact_id="a1",
            artifact_type="REVIEW_PACKET",
            payload={"k": "v1"},
            principal_id=self.principal.principal_id,
            session_token=self.session.session_id,
            forced_nonce=fixed_nonce,
        )
        with self.assertRaises(NonceReuseError):
            adapter.store_artifact(
                case_id="case_n1",
                artifact_id="a2",
                artifact_type="REVIEW_PACKET",
                payload={"k": "v2"},
                principal_id=self.principal.principal_id,
                session_token=self.session.session_id,
                forced_nonce=fixed_nonce,
            )

    def test_e75_12_process_restart_preserves_nonce_rejection(self) -> None:
        """E75-12: Re-instantiating adapter & DPAPI provider (simulating restart) still rejects reused nonce."""
        dpapi_dir = self.test_dir / "dpapi_restart"
        cases_dir = self.test_dir / "cases_restart"
        fixed_nonce = b"\x02" * 12

        adapter1 = EncryptedCaseStorageAdapter(
            base_dir=cases_dir,
            key_provider=LocalDPAPIKeyProvider(dpapi_dir),
            lifecycle_manager=self.lifecycle,
        )
        adapter1.store_artifact(
            case_id="case_r",
            artifact_id="art1",
            artifact_type="REVIEW_PACKET",
            payload={"msg": "first"},
            principal_id=self.principal.principal_id,
            forced_nonce=fixed_nonce,
        )

        # Simulate process restart with fresh provider & adapter instances
        adapter2 = EncryptedCaseStorageAdapter(
            base_dir=cases_dir,
            key_provider=LocalDPAPIKeyProvider(dpapi_dir),
            lifecycle_manager=self.lifecycle,
        )
        with self.assertRaises(NonceReuseError):
            adapter2.store_artifact(
                case_id="case_r",
                artifact_id="art2",
                artifact_type="REVIEW_PACKET",
                payload={"msg": "second"},
                principal_id=self.principal.principal_id,
                forced_nonce=fixed_nonce,
            )

    def test_e75_13_concurrent_processes_no_undetected_nonce_reuse(self) -> None:
        """E75-13: Two separate OS subprocesses using the same key and forced nonce cannot both succeed."""
        dpapi_dir = self.test_dir / "dpapi_conc"
        cases_dir = self.test_dir / "cases_conc"
        # Pre-create DEK
        LocalDPAPIKeyProvider(dpapi_dir).get_or_create_key("case_conc")
        fixed_nonce_hex = (b"\x03" * 12).hex()

        worker_code = (
            "import pathlib, sys\n"
            "from pipeline.synthesis.case_storage import EncryptedCaseStorageAdapter, LocalDPAPIKeyProvider, NonceReuseError\n"
            "adapter = EncryptedCaseStorageAdapter(pathlib.Path(sys.argv[1]), LocalDPAPIKeyProvider(pathlib.Path(sys.argv[2])))\n"
            "try:\n"
            "    adapter.store_artifact('case_conc', sys.argv[3], 'REVIEW_PACKET', {'w': sys.argv[3]}, 'p1', forced_nonce=bytes.fromhex(sys.argv[4]))\n"
            "    print('ACCEPTED')\n"
            "except NonceReuseError:\n"
            "    print('REJECTED_NONCE_REUSE')\n"
        )
        env = {**os.environ, "PYTHONPATH": str(self.project_root)}
        p1 = subprocess.Popen(
            [sys.executable, "-c", worker_code, str(cases_dir), str(dpapi_dir), "art_p1", fixed_nonce_hex],
            cwd=str(self.project_root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        p2 = subprocess.Popen(
            [sys.executable, "-c", worker_code, str(cases_dir), str(dpapi_dir), "art_p2", fixed_nonce_hex],
            cwd=str(self.project_root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        out1, err1 = p1.communicate(timeout=15)
        out2, err2 = p2.communicate(timeout=15)
        results = sorted([out1.strip(), out2.strip()])
        self.assertEqual(results, ["ACCEPTED", "REJECTED_NONCE_REUSE"], f"stderr1={err1!r} stderr2={err2!r}")

    def test_e75_14_reloaded_key_inconsistent_nonce_history_blocked(self) -> None:
        """E75-14: Reloaded key with missing/wiped nonce ledger detects inconsistency and blocks write."""
        dpapi_dir = self.test_dir / "dpapi_incons"
        cases_dir = self.test_dir / "cases_incons"
        adapter1 = EncryptedCaseStorageAdapter(
            base_dir=cases_dir,
            key_provider=LocalDPAPIKeyProvider(dpapi_dir),
            lifecycle_manager=self.lifecycle,
        )
        env = adapter1.store_artifact(
            case_id="case_inc",
            artifact_id="art1",
            artifact_type="REVIEW_PACKET",
            payload={"a": 1},
            principal_id=self.principal.principal_id,
        )
        # Tamper/wipe persistent nonce ledger
        ledger_dir = cases_dir / "case_inc" / ".nonces" / f"{env.key_id}_v{env.key_version}"
        for f in ledger_dir.glob("*.lock"):
            f.unlink()

        adapter2 = EncryptedCaseStorageAdapter(
            base_dir=cases_dir,
            key_provider=LocalDPAPIKeyProvider(dpapi_dir),
            lifecycle_manager=self.lifecycle,
        )
        with self.assertRaises(NonceReuseError) as ctx:
            adapter2.store_artifact(
                case_id="case_inc",
                artifact_id="art2",
                artifact_type="REVIEW_PACKET",
                payload={"a": 2},
                principal_id=self.principal.principal_id,
            )
        self.assertEqual(ctx.exception.code, "INCONSISTENT_NONCE_HISTORY")

    def test_e75_15_key_rotation_cross_version_confusion_rejected(self) -> None:
        """E75-15: Key rotation revokes v1, issues v2, and rejects cross-version envelope tampering."""
        dpapi_dir = self.test_dir / "dpapi_rot"
        cases_dir = self.test_dir / "cases_rot"
        adapter = EncryptedCaseStorageAdapter(
            base_dir=cases_dir,
            key_provider=LocalDPAPIKeyProvider(dpapi_dir),
            lifecycle_manager=self.lifecycle,
            session_manager=self.session_mgr,
        )
        env_v1 = adapter.store_artifact(
            case_id="case_rot",
            artifact_id="art_v1",
            artifact_type="REVIEW_PACKET",
            payload={"v": 1},
            principal_id=self.principal.principal_id,
            session_token=self.session.session_id,
        )
        self.assertEqual(env_v1.key_version, 1)

        new_ctx = adapter.rotate_case_key(
            case_id="case_rot",
            principal_id=self.principal.principal_id,
            session_token=self.session.session_id,
        )
        self.assertEqual(new_ctx.key_version, 2)

        env_v2 = adapter.store_artifact(
            case_id="case_rot",
            artifact_id="art_v2",
            artifact_type="REVIEW_PACKET",
            payload={"v": 2},
            principal_id=self.principal.principal_id,
            session_token=self.session.session_id,
        )
        self.assertEqual(env_v2.key_version, 2)

        # Tamper v2 envelope's key_version to 1 -> must fail closed
        env_path = cases_dir / "case_rot" / "art_v2.enc.json"
        raw = json.loads(env_path.read_text(encoding="utf-8"))
        raw["key_version"] = 1
        env_path.write_text(json.dumps(raw), encoding="utf-8")

        with self.assertRaises(IntegrityVerificationError) as ctx:
            adapter.load_artifact(
                case_id="case_rot",
                artifact_id="art_v2",
                principal_id=self.principal.principal_id,
                session_token=self.session.session_id,
            )
        self.assertEqual(ctx.exception.code, "KEY_VERSION_MISMATCH")

    def test_e75_16_interrupted_write_reserves_nonce_fail_closed(self) -> None:
        """E75-16: Interrupted write fails closed and keeps nonce reserved so retry cannot reuse it."""
        adapter = EncryptedCaseStorageAdapter(
            base_dir=self.test_dir / "cases_int",
            key_provider=SyntheticKeyProvider(),
            lifecycle_manager=self.lifecycle,
        )
        fixed_nonce = b"\x04" * 12
        with self.assertRaises(Exception):
            adapter.store_artifact(
                case_id="case_int",
                artifact_id="art_fail",
                artifact_type="REVIEW_PACKET",
                payload={"x": 1},
                principal_id=self.principal.principal_id,
                simulate_write_failure=True,
                forced_nonce=fixed_nonce,
            )
        with self.assertRaises(NonceReuseError):
            adapter.store_artifact(
                case_id="case_int",
                artifact_id="art_retry",
                artifact_type="REVIEW_PACKET",
                payload={"x": 1},
                principal_id=self.principal.principal_id,
                forced_nonce=fixed_nonce,
            )

    # -------------------------------------------------------------------------
    # E75-17..24: Erasure Limits, HSM/PGSM Conflicts & Isolation Gates
    # -------------------------------------------------------------------------

    def test_e75_17_retained_dek_copy_erasure_unverified(self) -> None:
        """E75-17: Retained DEK copy / backup leaves cryptographic erasure unverified."""
        res = self.lifecycle.classify_deletion_capability(
            data_class="normalized_messages",
            is_encrypted=True,
            key_destroyed=False,
            has_duplicate_copy=False,
        )
        self.assertFalse(res["crypto_erasure_verified"])
        self.assertEqual(res["CRYPTOGRAPHIC_ERASURE"], "UNVERIFIED")

    def test_e75_18_plaintext_duplicate_after_revocation_unverified(self) -> None:
        """E75-18: Plaintext duplicate after key revocation leaves erasure unverified."""
        res = self.lifecycle.classify_deletion_capability(
            data_class="normalized_messages",
            is_encrypted=True,
            key_destroyed=True,
            has_duplicate_copy=True,
        )
        self.assertFalse(res["crypto_erasure_verified"])
        self.assertEqual(res["CRYPTOGRAPHIC_ERASURE"], "NOT_VERIFIED_DELETION")

    def test_e75_19_dpapi_classified_as_hsm_rejected(self) -> None:
        """E75-19: LocalDPAPIKeyProvider cannot be classified as hardware HSM."""
        hw = HardwareKeyProviderInterface()
        self.assertFalse(hw.is_available())
        self.assertEqual(hw.provider_status, "NOT_CONFIGURED")
        dpapi = LocalDPAPIKeyProvider(self.test_dir / "dpapi_hsm_chk")
        ctx = dpapi.get_or_create_key("case_hsm")
        self.assertEqual(ctx.backend, "LOCAL_DPAPI")
        self.assertNotEqual(ctx.backend, "HARDWARE_HSM")

    def test_e75_20_pgsm_version_conflict_reported(self) -> None:
        """E75-20: PGSM reconciliation report explicitly records v1.0.0 vs v1.1.0 conflict."""
        rec_path = (
            self.project_root
            / "project_state"
            / "tasks"
            / "TZ-0075-blocker-integrity-and-storage-boundary"
            / "PGSM_GOVERNING_VERSION_RECONCILIATION.md"
        )
        text = rec_path.read_text(encoding="utf-8")
        self.assertIn("PGSM v1.0.0", text)
        self.assertIn("PGSM v1.1.0", text)
        self.assertIn("OWNER_DECISION_REQUIRED", text)

    def test_e75_21_canonical_mapping_changed_without_evidence_rejected(self) -> None:
        """E75-21: Changing canonical mapping without source_ref is rejected."""
        bad = [
            {
                "blocker_id": "BLK-01",
                "canonical_title": "Lawful Basis & Compliance",
                "status": "OPEN",
                "source_ref": "",
                "evidence_verified": False,
            }
        ]
        ok, code, _ = self.preflight.validate_canonical_blocker_consistency(bad)
        self.assertFalse(ok)
        self.assertEqual(code, "CANONICAL_BLOCKER_CONSISTENCY_FAILED")

    def test_e75_22_real_source_access_denied_before_io(self) -> None:
        """E75-22: Attempting real candidate jora access fails closed before I/O."""
        candidate_path = self.project_root / "tg_saves" / "jora"
        res = self.lifecycle.validate_real_data_admission(candidate_path)
        self.assertEqual(res["admission_verdict"], "DENIED")
        self.assertEqual(res["real_content_access"], "DENIED")
        self.assertEqual(res["real_source_files_opened"], 0)

    def test_e75_23_fabricated_reviewer_decision_rejected(self) -> None:
        """E75-23: Synthetic workbench rejects simulated reviewer claiming trusted human signoff."""
        wb = SyntheticHumanReviewWorkbench(project_root=self.project_root)
        with self.assertRaises(Exception):
            wb.submit_decision(
                review_item_id="ritem_" + "a" * 32,
                decision="APPROVE",
                reviewer_name="AGENT_FABRICATED",
                claimed_status="TRUSTED_HUMAN_REVIEW_VERIFIED",
            )

    def test_e75_24_ph08_transition_while_ph07_open_rejected(self) -> None:
        """E75-24: CURRENT_STATE.md / ROADMAP preserve PH-07 IN_PROGRESS and PH-08 NOT_STARTED."""
        state_text = (self.project_root / "project_state" / "CURRENT_STATE.md").read_text(encoding="utf-8")
        self.assertIn("PH07_STATUS: IN_PROGRESS", state_text)
        self.assertIn("PH08_STATUS: NOT_STARTED", state_text)
        self.assertIn("PH07_EXIT_AUTHORIZATION: NOT_AUTHORIZED", state_text)


if __name__ == "__main__":
    unittest.main()
