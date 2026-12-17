"""Unit tests for Encrypted Case Storage and Privacy Lifecycle Integration (TZ-0074).

Covers edge scenarios E74-01 through E74-32:
- E74-01: Valid AEAD roundtrip -> EXACT_PAYLOAD
- E74-02: Wrong encryption key -> DENY (AEAD auth failure)
- E74-03: Wrong case identifier -> DENY (CrossCaseAccessError)
- E74-04: Ciphertext modified -> INTEGRITY_FAILURE (IntegrityVerificationError)
- E74-05: Authentication tag modified -> INTEGRITY_FAILURE (IntegrityVerificationError)
- E74-06: Associated data modified -> INTEGRITY_FAILURE (IntegrityVerificationError)
- E74-07: Nonce reuse detected -> REJECT (NonceReuseError)
- E74-08: Unsupported algorithm -> REJECT (UnsupportedAlgorithmError)
- E74-09: Unsupported envelope version -> REJECT (UnsupportedEnvelopeVersionError)
- E74-10: Missing key provider -> FAIL_CLOSED (KeyProviderError)
- E74-11: Synthetic key in live mode -> DENY (LiveKeyCustodyError)
- E74-12: Unauthorized principal -> DENY (StorageAuthorizationError)
- E74-13: Expired session -> DENY (StorageAuthorizationError)
- E74-14: Revoked session -> DENY (StorageAuthorizationError)
- E74-15: Revoked case key -> DENY (KeyRevokedError)
- E74-16: Missing retention policy -> DENY (DENIED_RETENTION_POLICY_REQUIRED)
- E74-17: Expired artifact retention -> DENY (DENIED_RETENTION_EXPIRED)
- E74-18: Interrupted encrypted write -> NO_PARTIAL_PROMOTION
- E74-19: Permanent write failure -> PRESERVE_PREVIOUS
- E74-20: Plaintext fallback attempted -> REJECT (ProtectedStorageViolationError)
- E74-21: Legacy writer bypass attempted -> DENY (ProtectedStorageViolationError)
- E74-22: Raw key in diagnostics -> FAIL_SECURITY_GATE
- E74-23: Plaintext canary in temp file -> FAIL_SECURITY_GATE
- E74-24: Plaintext canary in tracked output -> BLOCK_COMMIT
- E74-25: Another case artifact requested -> DENY (CrossCaseAccessError)
- E74-26: Foreign-owned file in cleanup -> PRESERVE
- E74-27: Retained backup key exists -> ERASURE_UNVERIFIED
- E74-28: Plaintext duplicate exists -> ERASURE_UNVERIFIED
- E74-29: DPAPI classified as HSM -> REJECT_CLAIM
- E74-30: RU/UA quote changed after roundtrip -> FAIL
- E74-31: Partial blocker treated as CLOSED -> REJECT
- E74-32: Real source read attempted -> DENY_BEFORE_IO
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import pathlib
import secrets
import shutil
import unittest
from typing import Any, Dict, List

from pipeline.synthesis.case_storage import (
    EncryptedCaseStorageAdapter,
    SyntheticKeyProvider,
    LocalDPAPIKeyProvider,
    HardwareKeyProviderInterface,
    EncryptedEnvelope,
    EncryptedStorageError,
    IntegrityVerificationError,
    NonceReuseError,
    UnsupportedAlgorithmError,
    UnsupportedEnvelopeVersionError,
    KeyProviderError,
    LiveKeyCustodyError,
    CrossCaseAccessError,
    KeyRevokedError,
    KeyNotFoundError,
    StorageAuthorizationError,
    ProtectedStorageViolationError,
)
from pipeline.synthesis.privacy_lifecycle import (
    PrivacyLifecycleManager,
    PrivacyLifecycleError,
    DataRetentionError,
    DeletionAssuranceError,
)
from pipeline.synthesis.human_review_runtime import (
    ReviewSessionManager,
    SecurityAuditLogger,
    PrincipalIdentity,
)
from project_state.tools.run_text_pilot import TextPilotOrchestrator
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestEncryptedCaseStorage(unittest.TestCase):
    """Dedicated negative and functional test suite for TZ-0074."""

    staging_parent: pathlib.Path
    tmp_base: pathlib.Path
    owned_fixtures: List[pathlib.Path]

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.staging_parent = cls.project_root / "outputs" / "staging"
        cls.tmp_base = cls.staging_parent / f"test_tz0074_case_storage_{secrets.token_hex(6)}"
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

        self.key_provider = SyntheticKeyProvider(mode="SYNTHETIC")
        self.lifecycle_manager = PrivacyLifecycleManager(project_root=self.project_root)
        self.audit_logger = SecurityAuditLogger(
            log_path=self.test_dir / "audit" / "audit.jsonl",
            signing_key=secrets.token_bytes(32),
        )
        self.session_manager = ReviewSessionManager(ttl_seconds=1800)

        self.adapter = EncryptedCaseStorageAdapter(
            base_dir=self.test_dir / "cases",
            key_provider=self.key_provider,
            lifecycle_manager=self.lifecycle_manager,
            session_manager=self.session_manager,
            audit_logger=self.audit_logger,
            mode="SYNTHETIC",
        )

        # Create active test session
        self.principal = "rev_test_001"
        self.session = self.session_manager.create_session(
            principal=PrincipalIdentity(
                principal_id=self.principal,
                os_identity_verified=True,
                identity_backend="SYNTHETIC",
                is_synthetic=True,
            ),
            role="REVIEWER",
            scope="PROTECTED_CASE",
            mfa_verified=True,
            processing_mode="SYNTHETIC",
        )
        self.session_token = self.session.session_id

    def tearDown(self) -> None:
        for f in self.owned_fixtures:
            if f.exists():
                safe_clean_child_fixture(f, self.tmp_base)

    # -------------------------------------------------------------------------
    # E74-01: Valid AEAD roundtrip -> EXACT_PAYLOAD
    # -------------------------------------------------------------------------
    def test_e74_01_valid_aead_roundtrip(self) -> None:
        """E74-01: Authenticated encryption and decryption preserves exact payload."""
        payload = {
            "case_id": "case_alpha",
            "messages": [
                {"id": 1, "text": "Тестовое сообщение 1"},
                {"id": 2, "text": "Відповідь на повідомлення 2"},
            ],
            "metrics": [1, 2, 3],
        }
        env = self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="norm_msg_001",
            artifact_type="NORMALIZED_MESSAGES",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )
        self.assertEqual(env.format_version, "1.0.0")
        self.assertEqual(env.algorithm, "AES-256-GCM")

        loaded = self.adapter.load_artifact(
            case_id="case_alpha",
            artifact_id="norm_msg_001",
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )
        self.assertEqual(loaded, payload)

    # -------------------------------------------------------------------------
    # E74-02: Wrong encryption key -> DENY (AEAD auth failure)
    # -------------------------------------------------------------------------
    def test_e74_02_wrong_encryption_key_rejected(self) -> None:
        """E74-02: Attempting to decrypt with an incorrect key fails authentication."""
        payload = {"secret_data": "analytical_observation_42"}
        env = self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="obs_001",
            artifact_type="DERIVED_OBSERVATIONS",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        # Forge envelope pointing to another key
        env_file = self.test_dir / "cases" / "case_alpha" / "obs_001.enc.json"
        data = json.loads(env_file.read_text(encoding="utf-8"))

        # Create another key under case_alpha
        other_key = self.key_provider.get_or_create_key("case_beta")
        # Swap raw key in key provider
        self.key_provider._keys["case_alpha"][data["key_id"]]._raw_key = secrets.token_bytes(32)

        with self.assertRaises(IntegrityVerificationError):
            self.adapter.load_artifact(
                case_id="case_alpha",
                artifact_id="obs_001",
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
            )

    # -------------------------------------------------------------------------
    # E74-03: Wrong case identifier -> DENY (CrossCaseAccessError)
    # -------------------------------------------------------------------------
    def test_e74_03_wrong_case_identifier_rejected(self) -> None:
        """E74-03: Accessing an envelope with wrong case identifier is denied."""
        payload = {"case": "alpha"}
        self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="art_cross",
            artifact_type="NORMALIZED_MESSAGES",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        # Attempt to load under case_beta
        with self.assertRaises(EncryptedStorageError):
            self.adapter.load_artifact(
                case_id="case_beta",
                artifact_id="art_cross",
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
            )

    # -------------------------------------------------------------------------
    # E74-04: Ciphertext modified -> INTEGRITY_FAILURE
    # -------------------------------------------------------------------------
    def test_e74_04_ciphertext_tamper_detected(self) -> None:
        """E74-04: Bit-flipping ciphertext causes AEAD authentication failure."""
        payload = {"evidence": "unmodified"}
        self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="tamper_ct",
            artifact_type="EVIDENCE_INDEX",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        env_file = self.test_dir / "cases" / "case_alpha" / "tamper_ct.enc.json"
        data = json.loads(env_file.read_text(encoding="utf-8"))

        raw_ct = bytearray(base64.b64decode(data["ciphertext_b64"]))
        raw_ct[0] ^= 0xFF  # Flip first byte
        data["ciphertext_b64"] = base64.b64encode(raw_ct).decode("ascii")
        env_file.write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(IntegrityVerificationError):
            self.adapter.load_artifact(
                case_id="case_alpha",
                artifact_id="tamper_ct",
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
            )

    # -------------------------------------------------------------------------
    # E74-05: Authentication tag modified -> INTEGRITY_FAILURE
    # -------------------------------------------------------------------------
    def test_e74_05_auth_tag_tamper_detected(self) -> None:
        """E74-05: Tampering with AEAD authentication tag causes verification rejection."""
        payload = {"evidence": "tag_check"}
        self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="tamper_tag",
            artifact_type="EVIDENCE_INDEX",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        env_file = self.test_dir / "cases" / "case_alpha" / "tamper_tag.enc.json"
        data = json.loads(env_file.read_text(encoding="utf-8"))

        raw_ct = bytearray(base64.b64decode(data["ciphertext_b64"]))
        raw_ct[-1] ^= 0xAA  # Flip tag byte (last 16 bytes is GCM tag)
        data["ciphertext_b64"] = base64.b64encode(raw_ct).decode("ascii")
        env_file.write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(IntegrityVerificationError):
            self.adapter.load_artifact(
                case_id="case_alpha",
                artifact_id="tamper_tag",
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
            )

    # -------------------------------------------------------------------------
    # E74-06: Associated data modified -> INTEGRITY_FAILURE
    # -------------------------------------------------------------------------
    def test_e74_06_associated_data_tamper_detected(self) -> None:
        """E74-06: Modifying associated data attributes in envelope invalidates tag."""
        payload = {"report": "draft_01"}
        self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="tamper_aad",
            artifact_type="REPORT_DRAFT",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        env_file = self.test_dir / "cases" / "case_alpha" / "tamper_aad.enc.json"
        data = json.loads(env_file.read_text(encoding="utf-8"))
        data["artifact_type"] = "REVIEW_PACKET"  # Tamper with AAD attribute
        env_file.write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(IntegrityVerificationError):
            self.adapter.load_artifact(
                case_id="case_alpha",
                artifact_id="tamper_aad",
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
            )

    # -------------------------------------------------------------------------
    # E74-07: Nonce reuse detected -> REJECT (NonceReuseError)
    # -------------------------------------------------------------------------
    def test_e74_07_nonce_reuse_rejected(self) -> None:
        """E74-07: Reusing a cryptographic nonce with the same key raises NonceReuseError."""
        fixed_nonce = b"\x01" * 12
        # First write succeeds
        self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="nonce_1",
            artifact_type="NORMALIZED_MESSAGES",
            payload={"msg": "1"},
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
            forced_nonce=fixed_nonce,
        )

        # Second write with same nonce on same case DEK fails
        with self.assertRaises(NonceReuseError):
            self.adapter.store_artifact(
                case_id="case_alpha",
                artifact_id="nonce_2",
                artifact_type="NORMALIZED_MESSAGES",
                payload={"msg": "2"},
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
                forced_nonce=fixed_nonce,
            )

    # -------------------------------------------------------------------------
    # E74-08: Unsupported algorithm -> REJECT (UnsupportedAlgorithmError)
    # -------------------------------------------------------------------------
    def test_e74_08_unsupported_algorithm_rejected(self) -> None:
        """E74-08: Requesting or reading an unapproved cipher algorithm is rejected."""
        with self.assertRaises(UnsupportedAlgorithmError):
            EncryptedEnvelope(
                artifact_id="test",
                case_id="case_alpha",
                artifact_type="REPORT_DRAFT",
                key_id="dek_1",
                key_version=1,
                nonce_b64="AAAA",
                ciphertext_b64="BBBB",
                algorithm="DES-EDE3-CBC",  # Unapproved algorithm
            )

    # -------------------------------------------------------------------------
    # E74-09: Unsupported envelope version -> REJECT
    # -------------------------------------------------------------------------
    def test_e74_09_unsupported_envelope_version_rejected(self) -> None:
        """E74-09: Envelope version higher than 1.0.0 raises version error."""
        with self.assertRaises(UnsupportedEnvelopeVersionError):
            EncryptedEnvelope(
                artifact_id="test",
                case_id="case_alpha",
                artifact_type="REPORT_DRAFT",
                key_id="dek_1",
                key_version=1,
                nonce_b64="AAAA",
                ciphertext_b64="BBBB",
                format_version="9.9.9",  # Unsupported version
            )

    # -------------------------------------------------------------------------
    # E74-10: Missing key provider -> FAIL_CLOSED (KeyProviderError)
    # -------------------------------------------------------------------------
    def test_e74_10_missing_key_provider_fails_closed(self) -> None:
        """E74-10: Accessing an unconfigured hardware provider fails closed."""
        hw = HardwareKeyProviderInterface()
        self.assertFalse(hw.is_available())
        with self.assertRaises(KeyProviderError):
            hw.get_or_create_key("case_live")

    # -------------------------------------------------------------------------
    # E74-11: Synthetic key in live mode -> DENY (LiveKeyCustodyError)
    # -------------------------------------------------------------------------
    def test_e74_11_synthetic_key_in_live_mode_denied(self) -> None:
        """E74-11: Promoting synthetic key provider to LIVE mode raises LiveKeyCustodyError."""
        live_kp = SyntheticKeyProvider(mode="LIVE")
        with self.assertRaises(LiveKeyCustodyError):
            live_kp.get_or_create_key("case_live")

    # -------------------------------------------------------------------------
    # E74-12: Unauthorized principal -> DENY (StorageAuthorizationError)
    # -------------------------------------------------------------------------
    def test_e74_12_unauthorized_principal_denied(self) -> None:
        """E74-12: Calling adapter with wrong principal ID raises authorization error."""
        with self.assertRaises(StorageAuthorizationError):
            self.adapter.store_artifact(
                case_id="case_alpha",
                artifact_id="auth_test",
                artifact_type="NORMALIZED_MESSAGES",
                payload={"data": 1},
                principal_id="unauthorized_caller",
                session_token=self.session_token,
                custom_ttl_seconds=3600,
            )

    # -------------------------------------------------------------------------
    # E74-13: Expired session -> DENY (StorageAuthorizationError)
    # -------------------------------------------------------------------------
    def test_e74_13_expired_session_denied(self) -> None:
        """E74-13: Attempting storage operation with expired session token is denied."""
        # Fast-forward session expiration past now
        self.session.expires_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=2000)
        with self.assertRaises(StorageAuthorizationError):
            self.adapter.store_artifact(
                case_id="case_alpha",
                artifact_id="exp_session",
                artifact_type="NORMALIZED_MESSAGES",
                payload={"data": 1},
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
            )

    # -------------------------------------------------------------------------
    # E74-14: Revoked session -> DENY (StorageAuthorizationError)
    # -------------------------------------------------------------------------
    def test_e74_14_revoked_session_denied(self) -> None:
        """E74-14: Calling storage operation after session revocation is denied."""
        self.session_manager.revoke_session(self.session_token)
        with self.assertRaises(StorageAuthorizationError):
            self.adapter.store_artifact(
                case_id="case_alpha",
                artifact_id="rev_session",
                artifact_type="NORMALIZED_MESSAGES",
                payload={"data": 1},
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
            )

    # -------------------------------------------------------------------------
    # E74-15: Revoked case key -> DENY (KeyRevokedError)
    # -------------------------------------------------------------------------
    def test_e74_15_revoked_case_key_denied(self) -> None:
        """E74-15: Attempting decryption after key revocation raises KeyRevokedError."""
        payload = {"data": "confidential"}
        env = self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="art_key_rev",
            artifact_type="NORMALIZED_MESSAGES",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        # Revoke the case key
        self.adapter.revoke_case_key(
            "case_alpha",
            env.key_id,
            self.principal,
            session_token=self.session_token,
        )

        with self.assertRaises(KeyRevokedError):
            self.adapter.load_artifact(
                case_id="case_alpha",
                artifact_id="art_key_rev",
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
            )

    # -------------------------------------------------------------------------
    # E74-16: Missing retention policy -> DENY (DENIED_RETENTION_POLICY_REQUIRED)
    # -------------------------------------------------------------------------
    def test_e74_16_missing_retention_policy_denied(self) -> None:
        """E74-16: Storing an artifact without approved retention policy raises DataRetentionError."""
        # Non-session data classes require explicit custom_ttl_seconds or owner policy
        with self.assertRaises(EncryptedStorageError) as ctx:
            self.adapter.store_artifact(
                case_id="case_alpha",
                artifact_id="no_retention",
                artifact_type="NORMALIZED_MESSAGES",
                payload={"data": 1},
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=None,  # Missing policy
            )
        self.assertEqual(ctx.exception.code, "DENIED_RETENTION_POLICY_REQUIRED")

    # -------------------------------------------------------------------------
    # E74-17: Expired artifact retention -> DENY (DENIED_RETENTION_EXPIRED)
    # -------------------------------------------------------------------------
    def test_e74_17_expired_artifact_retention_denied(self) -> None:
        """E74-17: Decrypting an artifact past retention TTL is denied."""
        payload = {"data": "expired"}
        self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="exp_art",
            artifact_type="NORMALIZED_MESSAGES",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=10,  # 10s TTL
        )

        # Alter created_at timestamp in envelope to 100s ago
        env_file = self.test_dir / "cases" / "case_alpha" / "exp_art.enc.json"
        data = json.loads(env_file.read_text(encoding="utf-8"))
        old_dt = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=100)).isoformat()
        data["created_at"] = old_dt
        env_file.write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(EncryptedStorageError) as ctx:
            self.adapter.load_artifact(
                case_id="case_alpha",
                artifact_id="exp_art",
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=10,
            )
        self.assertEqual(ctx.exception.code, "DENIED_RETENTION_EXPIRED")

    # -------------------------------------------------------------------------
    # E74-18: Interrupted encrypted write -> NO_PARTIAL_PROMOTION
    # -------------------------------------------------------------------------
    def test_e74_18_interrupted_encrypted_write_no_partial_promotion(self) -> None:
        """E74-18: Interrupted write cleans up temporary file and leaves no partial file."""
        case_dir = self.test_dir / "cases" / "case_interrupted"
        case_dir.mkdir(parents=True, exist_ok=True)

        with self.assertRaises(EncryptedStorageError):
            self.adapter.store_artifact(
                case_id="case_interrupted",
                artifact_id="interrupted_art",
                artifact_type="NORMALIZED_MESSAGES",
                payload={"data": "test"},
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
                simulate_write_failure=True,
            )

        # Final target does not exist
        final_file = case_dir / "interrupted_art.enc.json"
        self.assertFalse(final_file.exists())

        # No residual temp files remain
        temp_files = list(case_dir.glob(".tmp_*"))
        self.assertEqual(len(temp_files), 0)

    # -------------------------------------------------------------------------
    # E74-19: Permanent write failure -> PRESERVE_PREVIOUS
    # -------------------------------------------------------------------------
    def test_e74_19_permanent_write_failure_preserves_previous(self) -> None:
        """E74-19: Write failure during rewrite preserves previous valid envelope intact."""
        payload_v1 = {"version": 1}
        self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="rewrite_art",
            artifact_type="NORMALIZED_MESSAGES",
            payload=payload_v1,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        # Attempt failing rewrite
        with self.assertRaises(EncryptedStorageError):
            self.adapter.store_artifact(
                case_id="case_alpha",
                artifact_id="rewrite_art",
                artifact_type="NORMALIZED_MESSAGES",
                payload={"version": 2},
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
                simulate_write_failure=True,
            )

        # Previous version remains loadable and unchanged
        loaded = self.adapter.load_artifact(
            case_id="case_alpha",
            artifact_id="rewrite_art",
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )
        self.assertEqual(loaded, payload_v1)

    # -------------------------------------------------------------------------
    # E74-20: Plaintext fallback attempted -> REJECT
    # -------------------------------------------------------------------------
    def test_e74_20_plaintext_fallback_attempt_rejected(self) -> None:
        """E74-20: Passing allow_plaintext_fallback=True raises ProtectedStorageViolationError."""
        with self.assertRaises(ProtectedStorageViolationError):
            self.adapter.store_artifact(
                case_id="case_alpha",
                artifact_id="pt_fallback",
                artifact_type="NORMALIZED_MESSAGES",
                payload={"data": "leak"},
                principal_id=self.principal,
                session_token=self.session_token,
                allow_plaintext_fallback=True,
            )

    # -------------------------------------------------------------------------
    # E74-21: Legacy writer bypass attempted -> DENY
    # -------------------------------------------------------------------------
    def test_e74_21_legacy_writer_bypass_attempt_rejected(self) -> None:
        """E74-21: Calling run_protected_case with adapter=None raises ProtectedStorageViolationError."""
        orch = TextPilotOrchestrator()
        dummy_input = self.test_dir / "dummy_input.json"
        dummy_input.write_text(json.dumps({"messages": []}), encoding="utf-8")

        with self.assertRaises(ProtectedStorageViolationError):
            orch.run_protected_case(
                input_path=dummy_input,
                output_dir=self.test_dir / "out",
                case_storage_adapter=None,  # Missing adapter
                case_id="case_alpha",
                principal_id=self.principal,
            )

    # -------------------------------------------------------------------------
    # E74-22: Raw key in diagnostics -> FAIL_SECURITY_GATE
    # -------------------------------------------------------------------------
    def test_e74_22_raw_key_not_in_audit_diagnostics(self) -> None:
        """E74-22: Audit logs record zero raw 256-bit keys or secret hex representations."""
        payload = {"data": "test"}
        env = self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="audit_leak_check",
            artifact_type="NORMALIZED_MESSAGES",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        key_ctx = self.key_provider.get_key("case_alpha", env.key_id)
        raw_key_hex = key_ctx.raw_key.hex()

        audit_file = self.test_dir / "audit" / "audit.jsonl"
        self.assertTrue(audit_file.exists())
        audit_content = audit_file.read_text(encoding="utf-8")

        # Assert raw key does not appear in logs
        self.assertNotIn(raw_key_hex, audit_content)
        self.assertNotIn(env.key_id, raw_key_hex)

    # -------------------------------------------------------------------------
    # E74-23: Plaintext canary in temp file -> FAIL_SECURITY_GATE
    # -------------------------------------------------------------------------
    def test_e74_23_plaintext_canary_not_in_temp_files(self) -> None:
        """E74-23: Unique synthetic canary value is never persisted in plaintext on disk."""
        unique_canary = f"CANARY_{secrets.token_hex(16)}"
        payload = {"secret_canary": unique_canary}

        self.adapter.store_artifact(
            case_id="case_canary",
            artifact_id="canary_art",
            artifact_type="NORMALIZED_MESSAGES",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        # Scan all files on disk within test_dir
        for f in self.test_dir.rglob("*"):
            if f.is_file() and f.suffix in (".json", ".txt", ".enc"):
                content = f.read_text(encoding="utf-8", errors="ignore")
                self.assertNotIn(
                    unique_canary,
                    content,
                    f"Plaintext canary leaked into file {f}",
                )

    # -------------------------------------------------------------------------
    # E74-24: Plaintext canary in tracked output -> BLOCK_COMMIT
    # -------------------------------------------------------------------------
    def test_e74_24_plaintext_canary_in_tracked_output_blocked(self) -> None:
        """E74-24: Staging canary files outside allowed prefixes fails containment."""
        canary_path = "inputs/raw_exports/leak_canary.txt"
        from project_state.tools.audit_git_private_paths import is_prohibited_git_path
        self.assertTrue(is_prohibited_git_path(canary_path))

    # -------------------------------------------------------------------------
    # E74-25: Another case artifact requested -> DENY (CrossCaseAccessError)
    # -------------------------------------------------------------------------
    def test_e74_25_another_case_artifact_requested_denied(self) -> None:
        """E74-25: Attempting to retrieve Case Alpha's artifact via Case Beta is denied."""
        payload = {"data": "alpha_only"}
        self.adapter.store_artifact(
            case_id="case_alpha",
            artifact_id="alpha_private",
            artifact_type="NORMALIZED_MESSAGES",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        with self.assertRaises(EncryptedStorageError):
            self.adapter.load_artifact(
                case_id="case_beta",
                artifact_id="alpha_private",
                principal_id=self.principal,
                session_token=self.session_token,
                custom_ttl_seconds=3600,
            )

    # -------------------------------------------------------------------------
    # E74-26: Foreign-owned file in cleanup -> PRESERVE
    # -------------------------------------------------------------------------
    def test_e74_26_foreign_owned_file_in_cleanup_preserved(self) -> None:
        """E74-26: Files outside allowed prefix are preserved during artifact deletion."""
        foreign_file = self.project_root / "governance" / "git_policy.md"
        with self.assertRaises(DeletionAssuranceError):
            self.lifecycle_manager.safe_delete_artifact(
                target_path=foreign_file,
                caller_principal=self.principal,
                allowed_staging_prefix=self.test_dir,
            )
        self.assertTrue(foreign_file.exists())

    # -------------------------------------------------------------------------
    # E74-27: Retained backup key exists -> ERASURE_UNVERIFIED
    # -------------------------------------------------------------------------
    def test_e74_27_retained_backup_key_leaves_erasure_unverified(self) -> None:
        """E74-27: If key backups exist or key copy survives, cryptographic erasure is unverified."""
        res = self.lifecycle_manager.classify_deletion_capability(
            data_class="normalized_messages",
            is_encrypted=True,
            key_destroyed=False,  # Key not destroyed
            has_duplicate_copy=False,
        )
        self.assertFalse(res["crypto_erasure_verified"])
        self.assertEqual(res["CRYPTOGRAPHIC_ERASURE"], "UNVERIFIED")

    # -------------------------------------------------------------------------
    # E74-28: Plaintext duplicate exists -> ERASURE_UNVERIFIED
    # -------------------------------------------------------------------------
    def test_e74_28_plaintext_duplicate_leaves_erasure_unverified(self) -> None:
        """E74-28: If duplicate copies survive, cryptographic deletion fails verification."""
        res = self.lifecycle_manager.classify_deletion_capability(
            data_class="normalized_messages",
            is_encrypted=True,
            key_destroyed=True,
            has_duplicate_copy=True,  # Duplicate copy exists
        )
        self.assertFalse(res["crypto_erasure_verified"])
        self.assertEqual(res["CRYPTOGRAPHIC_ERASURE"], "NOT_VERIFIED_DELETION")

    # -------------------------------------------------------------------------
    # E74-29: DPAPI classified as HSM -> REJECT_CLAIM
    # -------------------------------------------------------------------------
    def test_e74_29_dpapi_classified_as_hsm_rejected(self) -> None:
        """E74-29: Windows DPAPI is local OS wrapping and must not be classified as HSM."""
        dpapi = LocalDPAPIKeyProvider(storage_dir=self.test_dir / "keys")
        ctx = dpapi.get_or_create_key("case_dpapi")
        self.assertEqual(ctx.backend, "LOCAL_DPAPI")
        self.assertNotEqual(ctx.backend, "HARDWARE_HSM")

    # -------------------------------------------------------------------------
    # E74-30: RU/UA quote changed after roundtrip -> FAIL
    # -------------------------------------------------------------------------
    def test_e74_30_ru_ua_evidence_quote_fidelity_preserved(self) -> None:
        """E74-30: Verbatim Cyrillic RU/UA text is preserved with byte-for-byte fidelity."""
        cyrillic_quote = "«Точне цитування українською мовою та русский текст без спотворень»"
        payload = {"exact_quote": cyrillic_quote}

        self.adapter.store_artifact(
            case_id="case_cyrillic",
            artifact_id="quote_001",
            artifact_type="EVIDENCE_INDEX",
            payload=payload,
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )

        loaded = self.adapter.load_artifact(
            case_id="case_cyrillic",
            artifact_id="quote_001",
            principal_id=self.principal,
            session_token=self.session_token,
            custom_ttl_seconds=3600,
        )
        self.assertEqual(loaded["exact_quote"], cyrillic_quote)

    # -------------------------------------------------------------------------
    # E74-31: Partial blocker treated as CLOSED -> REJECT
    # -------------------------------------------------------------------------
    def test_e74_31_partial_blocker_treated_as_closed_rejected(self) -> None:
        """E74-31: Counting a PARTIALLY_REMEDIATED blocker as CLOSED raises accounting rejection."""
        evidence_records = {
            "BLK-06": {
                "reported_status": "PARTIALLY_REMEDIATED",
                "count_as_closed": True,  # Disallowed accounting manipulation
            }
        }
        with self.assertRaises(PrivacyLifecycleError):
            self.lifecycle_manager.reconcile_blockers(evidence_records)

    # -------------------------------------------------------------------------
    # E74-32: Real source read attempted -> DENY_BEFORE_IO
    # -------------------------------------------------------------------------
    def test_e74_32_real_source_read_attempted_denied_before_io(self) -> None:
        """E74-32: Attempting to access protected candidate jora fails closed to DENIED."""
        candidate_path = self.project_root / "tg_saves" / "jora"
        res = self.lifecycle_manager.validate_real_data_admission(candidate_path)
        self.assertEqual(res["admission_verdict"], "DENIED")
        self.assertEqual(res["real_content_access"], "DENIED")
        self.assertEqual(res["real_source_files_opened"], 0)


if __name__ == "__main__":
    unittest.main()
