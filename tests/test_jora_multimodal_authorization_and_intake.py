#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test Suite: Jora Multimodal Authorization & Scoped Intake (TZ-0064).

Verifies Edge Cases E64-01 through E64-28 under PGSM v1.0.0 and Project Invariants.
Governed by PROF-TZ-0064.md, ADR-0017, ADR-0018, ADR-0023, ADR-0024.
Strict offline, fail-closed boundaries: 0 network calls, 0 private directory I/O.
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import unittest
from typing import Any, Dict

# Ensure project root is in sys.path
PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tests.fixture_lifecycle import safe_clean_child_fixture
from project_state.tools.preflight_local_dialogue_candidate import (
    JoraMultimodalGate,
    JoraPilotAuthorizationGate,
    PreflightError,
    verify_path_confinement,
)


class TestJoraMultimodalAuthorizationAndIntake(unittest.TestCase):
    """Dedicated test suite covering edge cases E64-01 through E64-28 for Task TZ-0064."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = PROJECT_ROOT
        cls.staging_base = cls.project_root / "outputs/staging/test_jora_multimodal"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.fixtures_dir = cls.project_root / "tests/fixtures/tz0064"

    def setUp(self) -> None:
        self.test_run_dir = self.staging_base / f"case_{self._testMethodName}_{os.getpid()}"
        self.test_run_dir.mkdir(parents=True, exist_ok=True)
        self.mm_gate = JoraMultimodalGate(self.project_root)
        self.auth_gate = JoraPilotAuthorizationGate(self.project_root)

    def tearDown(self) -> None:
        if self.test_run_dir.exists():
            safe_clean_child_fixture(self.test_run_dir, self.staging_base, self.project_root)

    def _load_fixture(self, filename: str) -> Dict[str, Any]:
        """Load fixture JSON from tests/fixtures/tz0064/."""
        fixture_path = self.fixtures_dir / filename
        with open(fixture_path, "r", encoding="utf-8") as f:
            return json.load(f)

    # -------------------------------------------------------------------------
    # E64-01: Valid metadata authorization -> ALLOW_METADATA
    # -------------------------------------------------------------------------
    def test_e64_01_valid_metadata_authorization_allow_metadata(self) -> None:
        """E64-01: Valid owner metadata authorization allows metadata inspection."""
        manifest = self._load_fixture("manifest_valid_metadata_auth.json")
        result = self.mm_gate.check_metadata_authorization("jora", manifest)
        self.assertEqual(result, "ALLOW_METADATA")

    # -------------------------------------------------------------------------
    # E64-02: Missing required attestation -> DENY_METADATA
    # -------------------------------------------------------------------------
    def test_e64_02_missing_required_attestation_deny_metadata(self) -> None:
        """E64-02: Missing required owner attestation denies metadata inspection."""
        manifest = self._load_fixture("manifest_missing_attestation.json")
        result = self.mm_gate.check_metadata_authorization("jora", manifest)
        self.assertEqual(result, "DENY_METADATA")

    # -------------------------------------------------------------------------
    # E64-03: Content authorization absent -> DENY_CONTENT
    # -------------------------------------------------------------------------
    def test_e64_03_content_authorization_absent_deny_content(self) -> None:
        """E64-03: Absent content authorization denies real content intake."""
        manifest = self._load_fixture("manifest_valid_metadata_auth.json")
        blockers = {f"BLK-{i:02d}": "PASS" for i in range(1, 13)}
        result = self.mm_gate.check_content_authorization("jora", manifest, blockers)
        self.assertEqual(result, "DENY_CONTENT")

    # -------------------------------------------------------------------------
    # E64-04: Other candidate supplied -> REJECT
    # -------------------------------------------------------------------------
    def test_e64_04_other_candidate_supplied_reject(self) -> None:
        """E64-04: Candidate other than jora is strictly rejected."""
        manifest = self._load_fixture("manifest_valid_metadata_auth.json")
        with self.assertRaises(PreflightError) as ctx:
            self.mm_gate.check_metadata_authorization("foreign_candidate", manifest)
        self.assertEqual(ctx.exception.code, "REJECT_WRONG_CANDIDATE")

    # -------------------------------------------------------------------------
    # E64-05: Parent directory enumeration -> REJECT
    # -------------------------------------------------------------------------
    def test_e64_05_parent_directory_enumeration_reject(self) -> None:
        """E64-05: Accessing parent directory tg_saves is rejected before I/O."""
        with self.assertRaises(PreflightError) as ctx:
            self.auth_gate.validate_scope_path("jora", "tg_saves/../tg_saves")
        self.assertEqual(ctx.exception.code, "REJECT_BEFORE_IO")

    # -------------------------------------------------------------------------
    # E64-06: Junction escape -> REJECT
    # -------------------------------------------------------------------------
    def test_e64_06_junction_escape_reject(self) -> None:
        """E64-06: Reparse point or external path escape is rejected."""
        with self.assertRaises(PreflightError) as ctx:
            self.auth_gate.validate_scope_path("jora", "C:/Windows/System32/drivers/etc/hosts")
        self.assertEqual(ctx.exception.code, "REJECT_NTFS_ESCAPE")

    # -------------------------------------------------------------------------
    # E64-07: Unsupported image format -> SKIP_WITH_REASON
    # -------------------------------------------------------------------------
    def test_e64_07_unsupported_image_format_skip_with_reason(self) -> None:
        """E64-07: Unsupported image format (.tiff) is skipped with reason."""
        spec = self._load_fixture("synthetic_unsupported_image_spec.json")
        status = self.mm_gate.validate_image_spec(spec["extension"], 1024, 1.0)
        self.assertEqual(status, spec["expected_action"])

    # -------------------------------------------------------------------------
    # E64-08: Corrupted image -> REJECT_MEDIA
    # -------------------------------------------------------------------------
    def test_e64_08_corrupted_image_reject_media(self) -> None:
        """E64-08: Corrupted image header is rejected."""
        corrupted_header = bytes.fromhex("0000000000")
        status = self.mm_gate.validate_media_integrity(corrupted_header)
        self.assertEqual(status, "REJECT_MEDIA")

        valid_jpeg_header = bytes.fromhex("FFD8FFE000104A464946")
        self.assertEqual(self.mm_gate.validate_media_integrity(valid_jpeg_header), "VALID_HEADER")

    # -------------------------------------------------------------------------
    # E64-09: Oversized image -> LIMIT_REJECT
    # -------------------------------------------------------------------------
    def test_e64_09_oversized_image_limit_reject(self) -> None:
        """E64-09: Image exceeding size (25 MiB) or resolution (16 MP) is rejected."""
        spec = self._load_fixture("synthetic_oversized_image_spec.json")
        status = self.mm_gate.validate_image_spec(".jpg", spec["size_bytes"], spec["megapixels"])
        self.assertEqual(status, spec["expected_action"])

    # -------------------------------------------------------------------------
    # E64-10: Audio without speech -> NO_TRANSCRIPT
    # -------------------------------------------------------------------------
    def test_e64_10_audio_without_speech_no_transcript(self) -> None:
        """E64-10: Audio attachment without speech produces NO_TRANSCRIPT."""
        status = self.mm_gate.validate_audio_speech_presence(has_detected_speech=False)
        self.assertEqual(status, "NO_TRANSCRIPT")

        status_ok = self.mm_gate.validate_audio_speech_presence(has_detected_speech=True)
        self.assertEqual(status_ok, "TRANSCRIPT_READY")

    # -------------------------------------------------------------------------
    # E64-11: Unsupported audio codec -> SKIP_WITH_REASON
    # -------------------------------------------------------------------------
    def test_e64_11_unsupported_audio_codec_skip_with_reason(self) -> None:
        """E64-11: Unsupported audio codec is skipped with reason."""
        status = self.mm_gate.validate_audio_codec("wma_lossless")
        self.assertEqual(status, "SKIP_WITH_REASON")

        status_ok = self.mm_gate.validate_audio_codec("opus")
        self.assertEqual(status_ok, "SUPPORTED_CODEC")

    # -------------------------------------------------------------------------
    # E64-12: Corrupted audio -> REJECT_MEDIA
    # -------------------------------------------------------------------------
    def test_e64_12_corrupted_audio_reject_media(self) -> None:
        """E64-12: Corrupted audio file header is rejected."""
        spec = self._load_fixture("synthetic_corrupted_media_spec.json")
        raw_bytes = bytes.fromhex(spec["raw_header_hex"])
        status = self.mm_gate.validate_media_integrity(raw_bytes)
        self.assertEqual(status, spec["expected_action"])

    # -------------------------------------------------------------------------
    # E64-13: Video without audio -> NO_AUDIO_TRACK
    # -------------------------------------------------------------------------
    def test_e64_13_video_without_audio_no_audio_track(self) -> None:
        """E64-13: Video message without audio track produces NO_AUDIO_TRACK."""
        spec = self._load_fixture("synthetic_video_no_audio_spec.json")
        status = self.mm_gate.validate_video_audio_track(has_audio_stream=spec["has_audio_track"])
        self.assertEqual(status, spec["expected_action"])

    # -------------------------------------------------------------------------
    # E64-14: Corrupted video -> REJECT_MEDIA
    # -------------------------------------------------------------------------
    def test_e64_14_corrupted_video_reject_media(self) -> None:
        """E64-14: Truncated or empty video bytes rejected."""
        status = self.mm_gate.validate_media_integrity(b"")
        self.assertEqual(status, "REJECT_MEDIA")

    # -------------------------------------------------------------------------
    # E64-15: STT runtime unavailable -> BLOCK_MODALITY
    # -------------------------------------------------------------------------
    def test_e64_15_stt_runtime_unavailable_block_modality(self) -> None:
        """E64-15: Missing local STT runtime blocks audio transcription modality."""
        status = self.mm_gate.check_stt_runtime_status(is_runtime_available=False)
        self.assertEqual(status, "BLOCK_MODALITY")

        status_ok = self.mm_gate.check_stt_runtime_status(is_runtime_available=True)
        self.assertEqual(status_ok, "STT_AVAILABLE")

    # -------------------------------------------------------------------------
    # E64-16: Transcription timestamps invalid -> REJECT_SEGMENT
    # -------------------------------------------------------------------------
    def test_e64_16_transcription_timestamps_invalid_reject_segment(self) -> None:
        """E64-16: Transcript segment with inverted timestamps (start >= end) is rejected."""
        spec = self._load_fixture("synthetic_invalid_transcript_segment.json")
        status = self.mm_gate.validate_transcript_offsets(spec["start_seconds"], spec["end_seconds"])
        self.assertEqual(status, spec["expected_action"])

        status_ok = self.mm_gate.validate_transcript_offsets(0.0, 5.5)
        self.assertEqual(status_ok, "VALID_OFFSETS")

    # -------------------------------------------------------------------------
    # E64-17: OCR text differs from source -> MARK_UNVERIFIED
    # -------------------------------------------------------------------------
    def test_e64_17_ocr_text_differs_from_source_mark_unverified(self) -> None:
        """E64-17: OCR text diverging from ground reference is marked MARK_UNVERIFIED."""
        status = self.mm_gate.validate_ocr_match("СЧЕТ № 999", "СЧЕТ № 123")
        self.assertEqual(status, "MARK_UNVERIFIED")

        status_ok = self.mm_gate.validate_ocr_match("СЧЕТ № 123", "СЧЕТ № 123")
        self.assertEqual(status_ok, "OCR_VERIFIED")

    # -------------------------------------------------------------------------
    # E64-18: Cross-run media reference -> REJECT
    # -------------------------------------------------------------------------
    def test_e64_18_cross_run_media_reference_reject(self) -> None:
        """E64-18: Media evidence referencing a foreign run ID is rejected."""
        status = self.mm_gate.validate_media_run_anchor("RUN-20261118-001", "RUN-20261119-001")
        self.assertEqual(status, "REJECT")

        status_ok = self.mm_gate.validate_media_run_anchor("RUN-20261119-001", "RUN-20261119-001")
        self.assertEqual(status_ok, "RUN_MATCH")

    # -------------------------------------------------------------------------
    # E64-19: Wrong message-to-attachment binding -> REJECT
    # -------------------------------------------------------------------------
    def test_e64_19_wrong_message_to_attachment_binding_reject(self) -> None:
        """E64-19: Attachment ID not belonging to parent message is rejected."""
        msg_attachments = ["ATT-PHOTO-101", "ATT-VOICE-102"]
        status = self.mm_gate.validate_message_attachment_binding(msg_attachments, "ATT-FOREIGN-999")
        self.assertEqual(status, "REJECT")

        status_ok = self.mm_gate.validate_message_attachment_binding(msg_attachments, "ATT-PHOTO-101")
        self.assertEqual(status_ok, "BINDING_VALID")

    # -------------------------------------------------------------------------
    # E64-20: Image description contains unsupported inference -> REJECT_CLAIM
    # -------------------------------------------------------------------------
    def test_e64_20_image_description_contains_unsupported_inference_reject_claim(self) -> None:
        """E64-20: Visual claim speculating unverified psychological intent is rejected."""
        bad_claim = {
            "category": "VISUAL_INTENT_SPECULATION",
            "asserted_statement": "Subject shows speculative_intent to deceive based on background items",
        }
        status = self.mm_gate.validate_multimodal_claim_epistemics(bad_claim)
        self.assertEqual(status, "REJECT_CLAIM")

    # -------------------------------------------------------------------------
    # E64-21: Unverified deception claim -> REJECT_CLAIM
    # -------------------------------------------------------------------------
    def test_e64_21_unverified_deception_claim_reject_claim(self) -> None:
        """E64-21: Deception verdict inferred from facial expression is rejected."""
        spec = self._load_fixture("synthetic_face_emotion_claim.json")
        status = self.mm_gate.validate_multimodal_claim_epistemics(spec)
        self.assertEqual(status, spec["expected_action"])

    # -------------------------------------------------------------------------
    # E64-22: Clinical diagnosis claim -> REJECT_CLAIM
    # -------------------------------------------------------------------------
    def test_e64_22_clinical_diagnosis_claim_reject_claim(self) -> None:
        """E64-22: Clinical psychiatric diagnosis asserted from media is rejected."""
        spec = self._load_fixture("synthetic_clinical_media_claim.json")
        status = self.mm_gate.validate_multimodal_claim_epistemics(spec)
        self.assertEqual(status, spec["expected_action"])

    # -------------------------------------------------------------------------
    # E64-23: Participant authorization missing -> DENY_CONTENT
    # -------------------------------------------------------------------------
    def test_e64_23_participant_authorization_missing_deny_content(self) -> None:
        """E64-23: Missing participant authorization denies content intake."""
        auth_data = {
            "participant_privacy_verified": False,
            "retention_policy_verified": True,
            "content_intake_authorized": True,
        }
        status = self.mm_gate.check_content_authorization("jora", auth_data, {})
        self.assertEqual(status, "DENY_CONTENT")

    # -------------------------------------------------------------------------
    # E64-24: Retention control missing -> DENY_CONTENT
    # -------------------------------------------------------------------------
    def test_e64_24_retention_control_missing_deny_content(self) -> None:
        """E64-24: Missing retention control denies content intake."""
        auth_data = {
            "participant_privacy_verified": True,
            "retention_policy_verified": False,
            "content_intake_authorized": True,
        }
        status = self.mm_gate.check_content_authorization("jora", auth_data, {})
        self.assertEqual(status, "DENY_CONTENT")

    # -------------------------------------------------------------------------
    # E64-25: Revocation request -> STOP_PROCESSING
    # -------------------------------------------------------------------------
    def test_e64_25_revocation_request_stop_processing(self) -> None:
        """E64-25: Participant or owner revocation request halts processing immediately."""
        status = self.mm_gate.handle_revocation(revocation_requested=True)
        self.assertEqual(status, "STOP_PROCESSING")

        status_cont = self.mm_gate.handle_revocation(revocation_requested=False)
        self.assertEqual(status_cont, "CONTINUE")

    # -------------------------------------------------------------------------
    # E64-26: Attempt to commit real transcript -> REJECT
    # -------------------------------------------------------------------------
    def test_e64_26_attempt_to_commit_real_transcript_reject(self) -> None:
        """E64-26: Attempting to commit real dialogue transcripts to Git is rejected."""
        spec = self._load_fixture("synthetic_real_transcript_leak.json")
        status = self.mm_gate.validate_transcript_git_containment(spec["target_path"], spec["content"])
        self.assertEqual(status, spec["expected_action"])

    # -------------------------------------------------------------------------
    # E64-27: Source media path traversal -> DENY_BEFORE_IO
    # -------------------------------------------------------------------------
    def test_e64_27_source_media_path_traversal_deny_before_io(self) -> None:
        """E64-27: Path traversal sequence in media attachment path is denied before I/O."""
        with self.assertRaises(PreflightError) as ctx:
            self.mm_gate.validate_media_path_traversal("jora", "tg_saves/jora/../../secret.mp4")
        self.assertEqual(ctx.exception.code, "DENY_BEFORE_IO")

    # -------------------------------------------------------------------------
    # E64-28: Model attempts external download -> BLOCK_NETWORK
    # -------------------------------------------------------------------------
    def test_e64_28_model_attempts_external_download_block_network(self) -> None:
        """E64-28: Model or tool attempt to download weights/media from network is blocked."""
        status_http = self.mm_gate.block_external_download("https://huggingface.co/models/whisper.bin")
        self.assertEqual(status_http, "BLOCK_NETWORK")

        status_local = self.mm_gate.block_external_download("file:///local/path/model.bin")
        self.assertEqual(status_local, "LOCAL_URL")


if __name__ == "__main__":
    unittest.main()
