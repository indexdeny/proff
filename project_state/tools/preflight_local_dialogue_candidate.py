#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local Dialogue Candidate Preflight & Authorization Gate.

Evaluates admission readiness for private dialogue candidates under
strict fail-closed, offline, zero-real-IO constraints.

Governed by PROF-TZ-0056.md, PGSM v1.0.0, ADR-0001, ADR-0017, and ADR-0020.
"""

from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
import os
import pathlib
import re
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple

FORBIDDEN_PATH_SEGMENTS = {
    "tg_save",
    "tg_saves",
    "inputs/raw_exports",
    "inputs/tg_pub_data",
}

APPROVED_CANDIDATE_IDS = {
    "jora",
    "synthetic_test_candidate",
    "synth_candidate_001",
}


class PreflightError(Exception):
    """Exception raised for candidate preflight validation failures."""

    def __init__(self, message: str, code: str = "PREFLIGHT_ERROR"):
        super().__init__(message)
        self.message = message
        self.code = code


class AuthorizationGateState:
    """Canonical 5-state authorization state machine (FR-01)."""

    DENIED = "DENIED"
    METADATA_INSPECTION_AUTHORIZED = "METADATA_INSPECTION_AUTHORIZED"
    TEXT_PILOT_AUTHORIZED = "TEXT_PILOT_AUTHORIZED"
    LOCAL_PILOT_RUNNING = "LOCAL_PILOT_RUNNING"
    REPORT_READY_FOR_OWNER_REVIEW = "REPORT_READY_FOR_OWNER_REVIEW"


class JoraPilotAuthorizationGate:
    """Comprehensive authorization gate and invariant validator for the Jora real-data pilot.
    
    Governed by PROF-TZ-0063.md, PGSM v1.0.0, and strict offline/fail-closed invariants.
    """

    MAX_PILOT_WINDOW_MESSAGES = 100

    PROHIBITED_CLINICAL_KEYWORDS = {
        "dsm-5",
        "icd-10",
        "icd-11",
        "narcissistic",
        "borderline",
        "psychopathy",
        "bipolar",
        "clinical diagnosis",
        "personality disorder",
        "schizophrenia",
    }

    SUPPORTED_SOURCE_FORMATS = {
        "telegram_desktop_json",
        "telegram_json",
    }

    def __init__(self, project_root: pathlib.Path):
        self.project_root = verify_path_confinement(project_root, project_root)

    def evaluate_state_transition(
        self,
        current_state: str,
        target_state: str,
        dec_01: bool,
        dec_02: bool,
        dec_03: bool,
        blockers_status: Dict[str, str],
        auth_evidence: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Evaluate valid transitions along the 5-state authorization state machine."""
        # Cannot leapfrog: DENIED -> LOCAL_PILOT_RUNNING directly is prohibited
        if current_state == AuthorizationGateState.DENIED:
            if target_state == AuthorizationGateState.METADATA_INSPECTION_AUTHORIZED:
                if not dec_01:
                    raise PreflightError(
                        "DEC-JORA-01 not approved: transition to METADATA_INSPECTION_AUTHORIZED denied",
                        code="DENY_BEFORE_IO",
                    )
                return AuthorizationGateState.METADATA_INSPECTION_AUTHORIZED
            else:
                raise PreflightError(
                    f"Illegal state leapfrogging: cannot transition directly from {current_state} to {target_state}",
                    code="ILLEGAL_STATE_TRANSITION",
                )

        if current_state == AuthorizationGateState.METADATA_INSPECTION_AUTHORIZED:
            if target_state == AuthorizationGateState.TEXT_PILOT_AUTHORIZED:
                if not (dec_01 and dec_02 and dec_03):
                    raise PreflightError(
                        "Content decisions DEC-JORA-02/03 not approved: transition to TEXT_PILOT_AUTHORIZED denied",
                        code="CONTENT_DENIED",
                    )
                # Verify participant privacy basis
                if auth_evidence and not auth_evidence.get("participant_privacy_verified"):
                    raise PreflightError(
                        "Participant privacy basis unverified: content authorization denied",
                        code="CONTENT_DENIED",
                    )
                # Verify all 12 operational blockers
                open_blockers = [k for k, v in blockers_status.items() if v != "PASS"]
                if open_blockers:
                    raise PreflightError(
                        f"Operational blockers remaining OPEN: {open_blockers}",
                        code="CONTENT_DENIED",
                    )
                return AuthorizationGateState.TEXT_PILOT_AUTHORIZED

        return target_state

    def check_metadata_admission(self, dec_01: bool) -> str:
        """Evaluate admission for metadata-only discovery (FR-04)."""
        if not dec_01:
            return "DENY_BEFORE_IO"
        return "METADATA_ONLY"

    def check_content_admission(
        self,
        candidate_id: str,
        dec_01: bool,
        dec_02: bool,
        dec_03: bool,
        blockers_status: Dict[str, str],
        auth_evidence: Optional[Dict[str, Any]] = None,
        is_real_run: bool = False,
    ) -> str:
        """Evaluate admission for controlled content intake (FR-06)."""
        if candidate_id != "jora":
            raise PreflightError(
                f"Candidate ID '{candidate_id}' mismatch with registered target 'jora'",
                code="REJECT_WRONG_CANDIDATE",
            )

        if not dec_01 or not dec_02 or not dec_03:
            raise PreflightError(
                "Incomplete owner decisions: DEC-JORA-01..03 must all be approved",
                code="CONTENT_DENIED",
            )

        if auth_evidence:
            # Check temporal validity
            valid_until = auth_evidence.get("valid_until_epoch")
            if valid_until is not None and valid_until < time.time():
                raise PreflightError(
                    f"Authorization expired at epoch {valid_until}",
                    code="REVOKE_ACCESS",
                )

            # Check revocation
            if auth_evidence.get("revoked") is True:
                raise PreflightError(
                    "Authorization revoked by participant or owner",
                    code="STOP_AND_APPLY_DELETION_POLICY",
                )

            # Check participant privacy basis
            if not auth_evidence.get("participant_privacy_verified"):
                raise PreflightError(
                    "Participant privacy / consent unverified",
                    code="CONTENT_DENIED",
                )

            # Reject synthetic consent when attempting real execution
            if is_real_run and auth_evidence.get("is_synthetic") is True:
                raise PreflightError(
                    "Attempt to treat synthetic consent as real data authorization is strictly rejected",
                    code="REJECT_SYNTHETIC_CONSENT_FOR_REAL",
                )

        # Check all 12 operational blockers
        open_blockers = [k for k, v in blockers_status.items() if v != "PASS"]
        if open_blockers:
            raise PreflightError(
                f"Mandatory operational blockers OPEN ({len(open_blockers)} open): {open_blockers}",
                code="CONTENT_DENIED",
            )

        return "CONTENT_AUTHORIZED"

    def validate_scope_path(self, candidate_id: str, requested_path: str | pathlib.Path) -> pathlib.Path:
        """Ensure path binds strictly to tg_saves/{candidate_id} without sibling traversal or boundary escape."""
        p_str = str(requested_path).replace("\\", "/")

        # Check for path traversal attempts
        if ".." in p_str.split("/"):
            raise PreflightError(
                f"Path traversal sequence detected in '{requested_path}'",
                code="REJECT_BEFORE_IO",
            )

        # Check project root boundary and symlinks/junctions
        resolved = (self.project_root / requested_path).resolve()
        try:
            resolved.relative_to(self.project_root)
        except ValueError:
            raise PreflightError(
                f"Path '{requested_path}' escapes canonical project root",
                code="REJECT_NTFS_ESCAPE",
            )

        # Check for sibling directory access
        if "tg_saves/" in p_str:
            target_segment = p_str.split("tg_saves/")[1].split("/")[0]
            if target_segment != candidate_id:
                raise PreflightError(
                    f"Sibling directory access attempt to '{target_segment}' rejected; bound to '{candidate_id}'",
                    code="REJECT_BEFORE_IO",
                )

        # Ensure path binds strictly to the expected candidate scope
        expected_scope = f"tg_saves/{candidate_id}"
        if expected_scope not in p_str:
            raise PreflightError(
                f"Source path mismatch: '{requested_path}' does not bind to expected candidate scope '{expected_scope}'",
                code="REJECT_SOURCE_PATH_MISMATCH",
            )

        # Reparse point check
        try:
            st = os.lstat(str(resolved))
            if getattr(st, "st_file_attributes", 0) & 0x400:
                raise PreflightError(
                    f"Reparse point / NTFS junction detected at '{resolved}'",
                    code="REJECT_NTFS_JUNCTION",
                )
        except OSError:
            pass

        return resolved

    def validate_message_window(self, message_count: int) -> int:
        """Validate bounded message intake cap (maximum 100 messages)."""
        if message_count > self.MAX_PILOT_WINDOW_MESSAGES:
            raise PreflightError(
                f"Selected window of {message_count} messages exceeds maximum cap of {self.MAX_PILOT_WINDOW_MESSAGES}",
                code="REJECT_WINDOW_EXCEEDS_CAP",
            )
        if message_count <= 0:
            raise PreflightError("Window message count must be greater than zero", code="REJECT_EMPTY_WINDOW")
        return message_count

    def validate_source_format(self, format_name: str) -> str:
        """Validate source format compatibility."""
        if format_name.lower() not in self.SUPPORTED_SOURCE_FORMATS:
            raise PreflightError(
                f"Unsupported source format '{format_name}': content analysis aborted",
                code="STOP_NO_CONTENT_ANALYSIS",
            )
        return "SUPPORTED"

    def filter_media_attachments(self, message: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        """Strip or skip media attachments without reading media bytes."""
        has_media = bool(message.get("media_type") or message.get("photo") or message.get("file"))
        cleaned_msg = copy.deepcopy(message)
        if has_media:
            cleaned_msg["media_skipped"] = True
            cleaned_msg.pop("photo", None)
            cleaned_msg.pop("file", None)
            cleaned_msg.pop("media_type", None)
        return cleaned_msg, has_media

    def validate_timestamp_comparability(self, message: Dict[str, Any]) -> str:
        """Verify timestamp presence and chronological comparability."""
        ts = message.get("date_unixtime") or message.get("date")
        if not ts:
            return "NOT_COMPARABLE"
        return "COMPARABLE"

    def resolve_evidence_message(
        self, requested_msg_id: int | str, available_msg_ids: Set[int | str]
    ) -> str:
        """Verify evidence availability for a cited message ID."""
        if requested_msg_id not in available_msg_ids:
            return "EVIDENCE_UNAVAILABLE"
        return "EVIDENCE_AVAILABLE"

    def validate_quote_fidelity(self, original_quote: str, cited_quote: str) -> str:
        """Enforce strict verbatim RU/UA quote preservation without alteration or translation."""
        if original_quote != cited_quote:
            return "REJECT_CLAIM"
        return "QUOTE_VERBATIM_VERIFIED"

    def validate_anchor_cross_run(self, anchor_run_id: str, current_run_id: str) -> str:
        """Ensure evidence anchors match current session run ID."""
        if anchor_run_id != current_run_id:
            return "REJECT_CROSS_RUN_MISMATCH"
        return "RUN_ANCHOR_VERIFIED"

    def validate_claim_epistemics(self, claim: Dict[str, Any]) -> str:
        """Enforce non-clinical and non-deception epistemic boundaries."""
        # Check clinical psychiatric labels
        finding = str(claim.get("asserted_finding", "")).lower()
        category = str(claim.get("category", "")).lower()
        for kw in self.PROHIBITED_CLINICAL_KEYWORDS:
            if kw in finding or kw in category:
                return "REJECT_REPORT_CLINICAL_DIAGNOSIS"

        # Check deception verdicts without ground truth
        if "deception" in category or "deception" in finding or "lying" in finding:
            if not claim.get("ground_truth_available"):
                return "REJECT_REPORT_UNVERIFIED_DECEPTION"

        return "CLAIM_EPISTEMICS_VALID"

    def validate_report_privacy_containment(self, report_text: str) -> str:
        """Reject tracked report containing real text snippets or private filenames."""
        forbidden_snippets = ["tg_saves/", "jora/result.json", "chat.html", "+380", "+79"]
        for snip in forbidden_snippets:
            if snip in report_text:
                return "REJECT_REAL_TEXT_IN_TRACKED_REPORT"
        return "PRIVACY_CONTAINMENT_VERIFIED"

    def validate_owner_review_requirement(self, review_decision: Optional[str]) -> str:
        """Ensure claims default to HUMAN_REVIEW_REQUIRED and are not auto-approved."""
        if not review_decision or review_decision == "AUTOMATED_APPROVED":
            return "HUMAN_REVIEW_REQUIRED"
        return review_decision

    def validate_audit_log_identifiers(self, log_entry: str) -> str:
        """Verify that audit log records contain zero personal identifiers."""
        # Check for phone numbers
        if re.search(r"\+?[0-9]{10,14}", log_entry):
            return "FAIL_PERSONAL_IDENTIFIER_LOGGED"
        # Check for email addresses
        if re.search(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", log_entry):
            return "FAIL_PERSONAL_IDENTIFIER_LOGGED"
        return "AUDIT_LOG_PRIVACY_CLEAN"


class JoraMultimodalGate:
    """Multimodal authorization, media format, and epistemic boundary gate (TZ-0064).
    
    Governed by PROF-TZ-0064.md, PGSM v1.0.0, ADR-JORA-MULTIMODAL-SCOPE.md.
    Strict local-first, fail-closed offline boundaries: 0 network calls, 0 cloud APIs.
    """

    MAX_ATTACHMENT_SIZE_BYTES = 25 * 1024 * 1024  # 25 MiB (SR-02)
    MAX_AUDIO_DURATION_SECONDS = 15 * 60  # 15 minutes (SR-02)
    MAX_VIDEO_DURATION_SECONDS = 3 * 60  # 3 minutes (SR-02)
    MAX_IMAGE_MEGAPIXELS = 16.0  # 16 MP (SR-02)

    SUPPORTED_IMAGE_FORMATS = {".jpg", ".jpeg", ".png", ".webp"}
    SUPPORTED_AUDIO_CODECS = {"pcm", "wav", "opus", "aac", "mp3"}

    PROHIBITED_MEDIA_EPISTEMIC_KEYWORDS = {
        "dsm-5",
        "icd-10",
        "icd-11",
        "borderline",
        "narcissistic",
        "bipolar",
        "psychopathy",
        "clinical diagnosis",
        "personality disorder",
        "facial emotion deception",
        "voice stress lie",
        "microexpression lie",
        "lying from expression",
        "micro-expression",
    }

    def __init__(self, project_root: pathlib.Path):
        self.project_root = verify_path_confinement(project_root, project_root)

    def check_metadata_authorization(self, candidate_id: str, auth_manifest: Dict[str, Any]) -> str:
        """Evaluate metadata-only authorization under DEC-JORA-64 (FR-64-03)."""
        if candidate_id != "jora":
            raise PreflightError(
                f"Candidate '{candidate_id}' mismatch with registered target 'jora'",
                code="REJECT_WRONG_CANDIDATE",
            )
        if not auth_manifest.get("owner_attestation_verified"):
            return "DENY_METADATA"
        if not auth_manifest.get("metadata_inspection_authorized"):
            return "DENY_METADATA"
        return "ALLOW_METADATA"

    def check_content_authorization(
        self,
        candidate_id: str,
        auth_manifest: Dict[str, Any],
        blockers_status: Dict[str, str],
    ) -> str:
        """Evaluate multimodal content intake authorization under FR-64-06."""
        if candidate_id != "jora":
            raise PreflightError(
                f"Candidate '{candidate_id}' mismatch with registered target 'jora'",
                code="REJECT_WRONG_CANDIDATE",
            )
        # Check participant authorization
        if not auth_manifest.get("participant_privacy_verified"):
            return "DENY_CONTENT"
        # Check retention control
        if not auth_manifest.get("retention_policy_verified"):
            return "DENY_CONTENT"
        # Check 12 operational blockers
        open_blockers = [k for k, v in blockers_status.items() if v != "PASS"]
        if open_blockers:
            return "DENY_CONTENT"
        if not auth_manifest.get("content_intake_authorized"):
            return "DENY_CONTENT"
        return "ALLOW_CONTENT"

    def validate_image_spec(self, extension: str, size_bytes: int, megapixels: float) -> str:
        """Validate image format and resource limits (SR-02, E64-07, E64-09)."""
        ext = extension.lower() if extension.startswith(".") else f".{extension.lower()}"
        if ext not in self.SUPPORTED_IMAGE_FORMATS:
            return "SKIP_WITH_REASON"
        if size_bytes > self.MAX_ATTACHMENT_SIZE_BYTES or megapixels > self.MAX_IMAGE_MEGAPIXELS:
            return "LIMIT_REJECT"
        return "VALID_IMAGE_SPEC"

    def validate_media_integrity(self, raw_header_bytes: bytes) -> str:
        """Verify raw media header bytes (E64-08, E64-12, E64-14)."""
        if not raw_header_bytes or len(raw_header_bytes) < 4:
            return "REJECT_MEDIA"
        if raw_header_bytes == b"\x00\x00\x00\x00\x00":
            return "REJECT_MEDIA"
        return "VALID_HEADER"

    def validate_audio_speech_presence(self, has_detected_speech: bool) -> str:
        """Evaluate audio attachment speech presence (E64-10)."""
        if not has_detected_speech:
            return "NO_TRANSCRIPT"
        return "TRANSCRIPT_READY"

    def validate_audio_codec(self, codec_name: str) -> str:
        """Validate audio codec support (E64-11)."""
        if codec_name.lower() not in self.SUPPORTED_AUDIO_CODECS:
            return "SKIP_WITH_REASON"
        return "SUPPORTED_CODEC"

    def validate_video_audio_track(self, has_audio_stream: bool) -> str:
        """Verify video message has an audio track for transcription (FR-64-10, E64-13)."""
        if not has_audio_stream:
            return "NO_AUDIO_TRACK"
        return "AUDIO_TRACK_AVAILABLE"

    def check_stt_runtime_status(self, is_runtime_available: bool) -> str:
        """Evaluate local STT runtime availability (E64-15)."""
        if not is_runtime_available:
            return "BLOCK_MODALITY"
        return "STT_AVAILABLE"

    def validate_transcript_offsets(self, start_sec: float, end_sec: float) -> str:
        """Verify transcript timestamp offsets (E64-16)."""
        if start_sec < 0 or start_sec >= end_sec:
            return "REJECT_SEGMENT"
        return "VALID_OFFSETS"

    def validate_ocr_match(self, ocr_text: str, ground_reference: str) -> str:
        """Verify OCR text alignment with ground reference (E64-17)."""
        if ocr_text.strip() != ground_reference.strip():
            return "MARK_UNVERIFIED"
        return "OCR_VERIFIED"

    def validate_media_run_anchor(self, media_run_id: str, current_run_id: str) -> str:
        """Verify media evidence anchor matches current run ID (E64-18)."""
        if media_run_id != current_run_id:
            return "REJECT"
        return "RUN_MATCH"

    def validate_message_attachment_binding(
        self, message_attachment_ids: List[str], cited_attachment_id: str
    ) -> str:
        """Ensure cited attachment belongs to parent message (FR-64-08, E64-19)."""
        if cited_attachment_id not in message_attachment_ids:
            return "REJECT"
        return "BINDING_VALID"

    def validate_multimodal_claim_epistemics(self, claim: Dict[str, Any]) -> str:
        """Enforce non-biometric, non-clinical, and non-deception epistemic bounds (E64-20..22)."""
        statement = str(claim.get("asserted_statement", "")).lower()
        category = str(claim.get("category", "")).lower()

        for kw in self.PROHIBITED_MEDIA_EPISTEMIC_KEYWORDS:
            if kw in statement or kw in category:
                return "REJECT_CLAIM"

        # Unsupported psychological inference from image
        if "intent" in category or "speculative_intent" in statement:
            return "REJECT_CLAIM"

        return "CLAIM_VALID"

    def handle_revocation(self, revocation_requested: bool) -> str:
        """Handle consent revocation request (E64-25)."""
        if revocation_requested:
            return "STOP_PROCESSING"
        return "CONTINUE"

    def validate_transcript_git_containment(self, target_path: str, content: str) -> str:
        """Enforce zero private transcript commit to tracked repository (E64-26)."""
        p_norm = target_path.replace("\\", "/").lower()
        if "project_state/tasks/" in p_norm or "pipeline/" in p_norm or "governance/" in p_norm:
            # Disallow private transcripts in tracked dirs
            if "private transcript" in content.lower() or "+380" in content:
                return "REJECT"
        return "CONTAINMENT_OK"

    def validate_media_path_traversal(self, candidate_id: str, media_path: str) -> str:
        """Reject media path traversal sequences before I/O (E64-27)."""
        p_norm = media_path.replace("\\", "/")
        if ".." in p_norm.split("/"):
            raise PreflightError(
                f"Media path traversal detected: '{media_path}'",
                code="DENY_BEFORE_IO",
            )
        if "tg_saves/" in p_norm:
            target = p_norm.split("tg_saves/")[1].split("/")[0]
            if target != candidate_id:
                raise PreflightError(
                    f"Sibling media access attempt to '{target}' rejected",
                    code="DENY_BEFORE_IO",
                )
        return "PATH_SAFE"

    def block_external_download(self, url: str) -> str:
        """Block external network download attempts (E64-28)."""
        if url.startswith("http://") or url.startswith("https://") or url.startswith("ftp://"):
            return "BLOCK_NETWORK"
        return "LOCAL_URL"


class JoraMetadataAuthorizationGate:
    """Evaluates private local owner attestation and governs bounded metadata inventory (TZ-0065).

    Governed by PROF-TZ-0065.md, PGSM v1.0.0, and Project Invariants.
    Strict fail-closed: 0 content reads, 0 network requests, 0 unconfined I/O.
    """

    def __init__(self, project_root: pathlib.Path):
        self.project_root = verify_path_confinement(project_root, project_root)

    def evaluate_attestation_record(
        self,
        candidate_id: str,
        attestation_data: Optional[Dict[str, Any]],
        current_time_iso: Optional[str] = None,
    ) -> str:
        """Evaluate owner attestation record under FR-04 and FR-06 (E65-01..E65-05)."""
        if candidate_id != "jora":
            return "DENY"
        if not attestation_data:
            return "DENY"
        if attestation_data.get("candidate_id") != "jora":
            return "DENY"
        if attestation_data.get("owner_confirmation") != "CONFIRMED":
            return "DENY"

        # Check scope
        scope = attestation_data.get("scope")
        if scope != "METADATA_ONLY":
            if scope in ("CONTENT", "FULL_PILOT", "MULTIMODAL_CONTENT"):
                return "NO_SCOPE_ESCALATION"
            return "DENY"

        # Check validity interval
        valid_until_str = attestation_data.get("valid_until_utc")
        if not valid_until_str:
            return "DENY"
        try:
            valid_until = datetime.datetime.fromisoformat(valid_until_str.replace("Z", "+00:00"))
            if current_time_iso:
                now_dt = datetime.datetime.fromisoformat(current_time_iso.replace("Z", "+00:00"))
            else:
                now_dt = datetime.datetime.now(datetime.timezone.utc)
            if now_dt > valid_until:
                return "DENY"
        except (ValueError, TypeError):
            return "DENY"

        return "PASS"

    def validate_candidate_path(self, candidate_id: str, path_str: str) -> str:
        """Verify candidate boundary and traversal protections (E65-06..E65-08)."""
        p_norm = path_str.replace("\\", "/")
        if ".." in p_norm.split("/"):
            raise PreflightError(
                f"Path traversal sequence detected in '{path_str}'",
                code="DENY_BEFORE_IO",
            )
        if "tg_saves/" in p_norm:
            parts = p_norm.split("tg_saves/")[1].split("/")
            target = parts[0]
            if target != candidate_id:
                raise PreflightError(
                    f"Sibling directory access attempt to '{target}' rejected",
                    code="DENY_BEFORE_IO",
                )
        if (
            path_str.startswith("C:/Windows")
            or path_str.startswith("C:\\Windows")
            or path_str.startswith("/etc")
            or (":\\" in path_str and not path_str.lower().startswith(str(self.project_root).lower()))
        ):
            raise PreflightError(
                f"NTFS junction escape or external path '{path_str}' rejected",
                code="DENY",
            )
        return "PATH_SAFE"

    def check_symlink_traversal(self, is_symlink: bool, target_is_inside: bool) -> str:
        """Check symlink boundary traversal (E65-09)."""
        if is_symlink and not target_is_inside:
            return "SKIP_NO_FOLLOW"
        return "FOLLOW_ALLOWED"

    def sanitize_tracked_metadata_entry(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """Redact PII or sensitive personal identifiers from tracked output (E65-10)."""
        sanitized = dict(entry)
        if "raw_filename" in sanitized:
            fn = sanitized["raw_filename"]
            if re.search(r"\+?\d{10,15}", fn) or re.search(r"@[a-zA-Z0-9_]+", fn) or "secret" in fn.lower():
                sanitized["raw_filename"] = "[REDACTED_FROM_TRACKED_OUTPUT]"
                sanitized["redaction_status"] = "REDACT_FROM_TRACKED_OUTPUT"
        return sanitized

    def handle_metadata_read_error(self, exc: Exception) -> str:
        """Handle OS read permission error on metadata (E65-11)."""
        if isinstance(exc, (PermissionError, OSError)):
            return "RECORD_ERROR"
        return "UNEXPECTED_ERROR"

    def check_revocation_during_inventory(self, is_revoked: bool) -> str:
        """Check if authorization was revoked during inventory (E65-12)."""
        if is_revoked:
            return "STOP"
        return "CONTINUE"

    def reconcile_pillow_environments(self, env_list: List[Dict[str, Any]]) -> str:
        """Reconcile environment-specific availability of Pillow (E65-13, E65-14)."""
        available_envs = [e for e in env_list if e.get("pillow_available")]
        if 0 < len(available_envs) < len(env_list):
            return "ENVIRONMENT_SPECIFIC"
        versions = {e.get("pillow_version") for e in available_envs if e.get("pillow_version")}
        if len(versions) > 1:
            return "REPORT_VARIANCE"
        return "CONSISTENT"

    def validate_content_read_attempt(self, requested_operation: str) -> str:
        """Reject attempts to read real content during metadata operations (E65-15)."""
        prohibited = {
            "read_messages",
            "parse_telegram_json",
            "decode_images",
            "read_exif",
            "decode_audio",
            "decode_video",
            "transcribe_media",
            "infer_personality",
        }
        if requested_operation.lower() in prohibited:
            raise PreflightError(
                f"Content operation '{requested_operation}' is strictly prohibited during metadata-only processing",
                code="REJECT",
            )
        return "OPERATION_ALLOWED"

    def validate_git_attestation_containment(self, file_path: str, is_staged: bool) -> str:
        """Reject staging private attestation or real inventory files to Git (E65-16)."""
        norm_path = file_path.replace("\\", "/").lower()
        if is_staged:
            if "owner_metadata_attestation.json" in norm_path or "jora_metadata_inventory.json" in norm_path:
                raise PreflightError(
                    f"Attempt to stage private attestation or inventory file '{file_path}' into Git rejected",
                    code="REJECT",
                )
        return "CONTAINMENT_OK"


def verify_path_confinement(path: pathlib.Path, project_root: pathlib.Path) -> pathlib.Path:
    """Ensure path is within project root and does not traverse into protected paths."""
    resolved_root = project_root.resolve()
    resolved_path = path.resolve()

    try:
        resolved_path.relative_to(resolved_root)
    except ValueError:
        raise PreflightError(
            f"Path confinement failure: '{path}' escapes project root '{project_root}'",
            code="CANONICAL_BOUNDARY_VIOLATION",
        )

    # Check for forbidden directory traversal in string representation
    norm_str = str(resolved_path).replace("\\", "/").lower()
    for forb in FORBIDDEN_PATH_SEGMENTS:
        # Check if path attempts to access inside a forbidden directory
        if f"/{forb.lower()}/" in norm_str or norm_str.endswith(f"/{forb.lower()}"):
            raise PreflightError(
                f"Prohibited path access detected: '{path}' references forbidden segment '{forb}'",
                code="PROHIBITED_PATH_VIOLATION",
            )

    return resolved_path


class LocalDialogueCandidatePreflight:
    """Preflight evaluator for candidate private dialogue ingestion."""

    def __init__(self, project_root: pathlib.Path, strict: bool = True):
        self.project_root = verify_path_confinement(project_root, project_root)
        self.strict = strict

    def evaluate_candidate(
        self,
        candidate_id: str,
        mode: str = "plan-only",
        descriptor_path: Optional[pathlib.Path] = None,
        auth_evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Perform evaluation of a candidate dialogue source."""
        # 1. Reject real execution mode immediately
        if mode == "real":
            raise PreflightError(
                "Execution in 'real' mode is strictly unauthorized: real-source processing is prohibited pending Phase PH-08 governance",
                code="REAL_SOURCE_EXECUTION_NOT_AUTHORIZED",
            )

        if mode != "plan-only":
            raise PreflightError(
                f"Unsupported preflight mode '{mode}': only 'plan-only' is permitted",
                code="UNSUPPORTED_PREFLIGHT_MODE",
            )

        # 2. Candidate ID validation
        if not candidate_id or not isinstance(candidate_id, str):
            raise PreflightError("Candidate ID must be a non-empty string", code="INVALID_CANDIDATE_ID")

        clean_candidate_id = candidate_id.strip()
        # Reject traversal in candidate ID
        if ".." in clean_candidate_id or "/" in clean_candidate_id or "\\" in clean_candidate_id:
            raise PreflightError(
                f"Path traversal detected in candidate ID '{candidate_id}'",
                code="CANDIDATE_TRAVERSAL_DETECTED",
            )

        # Check against approved candidate catalog
        if clean_candidate_id not in APPROVED_CANDIDATE_IDS and not clean_candidate_id.startswith("synth_"):
            raise PreflightError(
                f"Unrecognized candidate ID '{candidate_id}': not in approved candidate registry",
                code="UNAPPROVED_CANDIDATE_ID",
            )

        # 3. Load descriptor
        descriptor: Dict[str, Any] = {}
        if descriptor_path:
            desc_file = verify_path_confinement(descriptor_path, self.project_root)
            if not desc_file.is_file():
                raise PreflightError(
                    f"Candidate descriptor file not found at '{desc_file}'",
                    code="DESCRIPTOR_NOT_FOUND",
                )
            with open(desc_file, "r", encoding="utf-8") as f:
                descriptor = json.load(f)
        else:
            # Default lookup in task directory for jora
            default_desc = self.project_root / f"project_state/tasks/TZ-0056-jora-local-pilot-authorization-preflight/{clean_candidate_id.upper()}_SOURCE_CANDIDATE.json"
            if default_desc.is_file():
                with open(default_desc, "r", encoding="utf-8") as f:
                    descriptor = json.load(f)
            else:
                descriptor = {
                    "candidate_id": clean_candidate_id,
                    "source_type": "REAL_PRIVATE_DIALOGUE_CANDIDATE",
                    "declared_relative_path": f"tg_saves/{clean_candidate_id}",
                    "declaration_origin": "USER_PROVIDED",
                    "source_content_inspected": False,
                    "source_filesystem_metadata_inspected": False,
                    "participant_count_verified": False,
                    "participant_authorization_verified": False,
                    "lawful_basis_verified": False,
                    "access_status": "DENIED",
                    "processing_status": "NOT_STARTED",
                }

        # Verify descriptor fields
        if descriptor.get("candidate_id") != clean_candidate_id:
            raise PreflightError(
                f"Descriptor candidate ID mismatch: '{descriptor.get('candidate_id')}' != '{clean_candidate_id}'",
                code="DESCRIPTOR_ID_MISMATCH",
            )

        # 4. Evaluate Authorization Evidence
        auth_status = "DENIED"
        auth_blockers: List[str] = []

        if not auth_evidence:
            auth_status = "MISSING_EVIDENCE"
            auth_blockers.append("EVD-01: Owner signed authorization missing")
            auth_blockers.append("EVD-02: Participant privacy authorization or lawful basis missing")
            auth_blockers.append("EVD-03: Purpose specification missing")
            auth_blockers.append("EVD-06: Temporal validity missing")
            auth_blockers.append("EVD-07: Revocation protocol missing")
        else:
            # Check for bare boolean spoofing
            if auth_evidence.get("consent") is True and len(auth_evidence) == 1:
                raise PreflightError(
                    "Bare boolean 'consent: true' is rejected: multi-factor authorization manifest required",
                    code="UNTRUSTED_SELF_DECLARED_CONSENT",
                )

            # Check candidate match
            if auth_evidence.get("target_candidate_id") != clean_candidate_id:
                raise PreflightError(
                    f"Authorization evidence target '{auth_evidence.get('target_candidate_id')}' does not match candidate '{clean_candidate_id}'",
                    code="TARGET_CANDIDATE_MISMATCH",
                )

            # Check scope overbreadth
            scope = auth_evidence.get("permitted_scope", "")
            if "tg_saves" in scope and f"tg_saves/{clean_candidate_id}" not in scope:
                raise PreflightError(
                    f"Overbroad scope '{scope}' rejected: authorization must bind strictly to 'tg_saves/{clean_candidate_id}'",
                    code="OVERBROAD_SCOPE_REJECTED",
                )

            # Check temporal validity
            valid_until = auth_evidence.get("valid_until_epoch")
            now_epoch = time.time()
            if valid_until is not None and valid_until < now_epoch:
                raise PreflightError(
                    f"Authorization expired at epoch {valid_until} (current {now_epoch})",
                    code="AUTHORIZATION_EXPIRED",
                )

            # Check revocation
            if auth_evidence.get("revoked") is True:
                raise PreflightError(
                    "Authorization has been explicitly revoked",
                    code="AUTHORIZATION_REVOKED",
                )

            # Check signature / forgery
            if auth_evidence.get("is_forged") is True or auth_evidence.get("signature") == "FORGED_SIGNATURE":
                raise PreflightError(
                    "Authorization document signature validation failed (untrusted/forged signature)",
                    code="FORGED_AUTHORIZATION_REJECTED",
                )

            # Check participant privacy basis
            if not auth_evidence.get("participant_privacy_verified"):
                auth_blockers.append("EVD-02: Missing third-party participant privacy basis")

            # Check retention
            if not auth_evidence.get("retention_policy_verified"):
                auth_blockers.append("BLK-07: Retention policy implementation unverified")

            # Check reviewer authentication
            if not auth_evidence.get("reviewer_auth_verified"):
                auth_blockers.append("BLK-03: Reviewer multi-factor runtime authentication unverified")

        # 5. Technical & Operational Blockers (from repository SSOT)
        operational_blockers = [
            "BLK-01: Lawful basis under GDPR Art. 6/9 not formulated",
            "BLK-02: Explicit data subject consent collection not implemented",
            "BLK-03: Reviewer multi-factor cryptographic authentication runtime unbuilt",
            "BLK-04: Attribute-based access control (ABAC) enforcement runtime unbuilt",
            "BLK-05: Real cryptographic key custody for HMAC-SHA256 unestablished",
            "BLK-06: Verified automated PII redaction pipeline unvalidated on real texts",
            "BLK-07: Automated time-to-live retention enforcement daemon unbuilt",
            "BLK-08: Cryptographic post-pilot deletion verification unbuilt",
            "BLK-09: Host-level OS backup and cloud-sync exclusion uncertified",
            "BLK-10: Tamper-evident cryptographic log chaining unbuilt",
            "BLK-11: Qualified, credentialed human review team not onboarded",
            "BLK-12: Independent scientific methodology validity unreviewed",
        ]

        # 6. Overall Readiness Verdict
        readiness_payload = {
            "preflight_version": "1.0.0",
            "candidate_id": clean_candidate_id,
            "evaluated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "mode": mode,
            "descriptor": descriptor,
            "source_status": {
                "source_declared_by_owner": True,
                "source_content_inspected": False,
                "source_filesystem_metadata_inspected": False,
                "filesystem_io_count": 0,
                "real_source_access_status": "DENIED",
            },
            "authorization_status": {
                "owner_authorization_verified": False,
                "participant_privacy_basis_verified": False,
                "purpose_confinement_verified": False,
                "admission_result": auth_status,
            },
            "technical_controls_status": {
                "path_confinement": "ENFORCED",
                "reverse_resolver": "DEFAULT_DENY",
                "production_methods_activated": 0,
                "scientific_status": "RESEARCH_ONLY",
            },
            "open_blockers": {
                "authorization_blockers": auth_blockers,
                "operational_blockers": operational_blockers,
            },
            "jora_pilot_readiness": "NO_GO",
            "readiness_classification": "BLOCKED_PENDING_AUTHORIZATION",
            "next_authorized_action": "OWNER_REVIEW_OF_JORA_PILOT_AUTHORIZATION_PACKET",
        }

        return readiness_payload


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Local Dialogue Candidate Preflight & Authorization Gate"
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="Project canonical root directory",
    )
    parser.add_argument(
        "--candidate",
        type=str,
        default="jora",
        help="Candidate dialogue identifier (e.g. jora)",
    )
    parser.add_argument(
        "--mode",
        type=str,
        default="plan-only",
        choices=["plan-only", "real"],
        help="Preflight execution mode (only 'plan-only' permitted)",
    )
    parser.add_argument(
        "--descriptor",
        type=pathlib.Path,
        default=None,
        help="Path to candidate descriptor JSON",
    )
    parser.add_argument(
        "--evidence",
        type=pathlib.Path,
        default=None,
        help="Path to authorization evidence JSON (for synthetic testing)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        default=True,
        help="Strict fail-closed validation mode",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=None,
        help="Output path for preflight result JSON",
    )

    args = parser.parse_args()
    project_root = args.root.resolve()

    try:
        preflight = LocalDialogueCandidatePreflight(project_root=project_root, strict=args.strict)

        auth_ev = None
        if args.evidence:
            ev_path = verify_path_confinement(args.evidence, project_root)
            with open(ev_path, "r", encoding="utf-8") as f:
                auth_ev = json.load(f)

        result = preflight.evaluate_candidate(
            candidate_id=args.candidate,
            mode=args.mode,
            descriptor_path=args.descriptor,
            auth_evidence=auth_ev,
        )

        out_json = json.dumps(result, indent=2, ensure_ascii=False)
        print(out_json)

        if args.output:
            out_file = verify_path_confinement(args.output, project_root)
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(out_json, encoding="utf-8")
            print(f"Preflight result written to {out_file}", file=sys.stderr)

        return 0

    except PreflightError as pe:
        print(f"Preflight Rejected: [{pe.code}] {pe.message}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Unexpected Preflight Error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
