"""
Evidence Anchors, Observation Contracts, and Provenance Verification Engine
Task: TZ-0014-evidence-contract-hardening (Hardened v1.1.0 Contract)
Phase: PH-06 — Evidence & Analysis Contracts
Governance: PGSM v1.0.0
Author: Antigravity Agent
Operating Invariants: INV-01 through INV-20
"""

from __future__ import annotations

import enum
import hashlib
import json
import os
import pathlib
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union


class EvidenceAvailabilityStatus(str, enum.Enum):
    AVAILABLE = "AVAILABLE"
    MISSING_SOURCE = "MISSING_SOURCE"
    INVALID_REFERENCE = "INVALID_REFERENCE"
    UNVERIFIABLE = "UNVERIFIABLE"


class ObservationVerificationStatus(str, enum.Enum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    CLAIM_UNVERIFIED = "CLAIM_UNVERIFIED"
    REJECTED = "REJECTED"


class ObservationCategory(str, enum.Enum):
    MESSAGE_TEXT_PRESENT = "MESSAGE_TEXT_PRESENT"
    REPLY_REFERENCE_PRESENT = "REPLY_REFERENCE_PRESENT"
    MEDIA_REFERENCE_PRESENT = "MEDIA_REFERENCE_PRESENT"
    EXPLICIT_TIME_MENTION = "EXPLICIT_TIME_MENTION"
    NAMED_ENTITY_MENTION = "NAMED_ENTITY_MENTION"
    STRUCTURAL_METADATA_PRESENT = "STRUCTURAL_METADATA_PRESENT"
    UNVERIFIED_FREE_TEXT = "UNVERIFIED_FREE_TEXT"


class SourceReferenceStatus(str, enum.Enum):
    VALID = "VALID"
    INVALID = "INVALID"
    UNRESOLVED = "UNRESOLVED"


class QuoteIntegrityStatus(str, enum.Enum):
    MATCH = "MATCH"
    MISMATCH = "MISMATCH"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ClaimVerificationStatus(str, enum.Enum):
    VERIFIED = "VERIFIED"
    CLAIM_UNVERIFIED = "CLAIM_UNVERIFIED"
    REJECTED = "REJECTED"


class EvidenceEngine:
    """
    Evidence and observation layer engine for PsychoPassport Engine (proff).
    Enforces deterministic evidence identity, strict observation separation,
    multi-axis trust model (source reference, quote integrity, claim verification),
    structural category predicates, exact text preservation, and policy guards.
    """

    DEFAULT_CONTRACT_VERSION = "1.1.0"
    LEGACY_CONTRACT_VERSION = "1.0.0"
    TASK_ID = "TZ-0014-evidence-contract-hardening"
    SCHEMA_VERSION = "1.1.0"

    # Forbidden patterns for observations under FR-11 / Invariants INV-11..INV-15
    FORBIDDEN_CLAIM_PATTERNS = [
        re.compile(r"\b(deception|deceit|lying|lie|обман|ложь|лжи|неискренност|неискренн)\b", re.IGNORECASE),
        re.compile(r"\b(psychiatric|psychiatric diagnosis|диагноз|расстройство личности)\b", re.IGNORECASE),
        re.compile(r"\b(personality trait|психотип|акцентуация|big five|hexaco|dark triad|sd3)\b", re.IGNORECASE),
        re.compile(r"\b(manipulation probability|вероятность манипуляции|манипулятивн|манипуляц)\b", re.IGNORECASE),
        re.compile(r"\b(confidence:\s*0\.\d+|p\s*<\s*0\.\d+|95%\s*ci|доверительный интервал)\b", re.IGNORECASE),
        re.compile(r"(scantest|scan[- ]?анализ|\bscan\b|statement analysis)", re.IGNORECASE),
    ]

    def __init__(
        self,
        project_root: pathlib.Path,
        overwrite: bool = True,
        contract_version: str = "1.0.0",
        task_id: Optional[str] = None,
    ) -> None:
        self.project_root = project_root.resolve()
        self.overwrite = overwrite
        self.contract_version = contract_version
        self.task_id = task_id or (self.TASK_ID if contract_version == "1.1.0" else "TZ-0013-evidence-contracts-synthetic-pilot")
        self.schema_version = "1.1.0" if contract_version == "1.1.0" else "1.0.0"

    @staticmethod
    def derive_evidence_id(
        source_sha256: str,
        chat_id: Any,
        message_id: Any,
        source_record_index: int,
        contract_version: str = "1.0.0",
    ) -> str:
        """
        Derive deterministic, collision-resistant evidence ID from the canonical 4-tuple.
        - v1.0.0 produces 16 hex chars (64-bit entropy): 'ev_' + sha256[:16]
        - v1.1.0 produces 32 hex chars (128-bit entropy): 'ev_' + sha256[:32]
        Invariant: Never uses random UUIDs, PII, or runtime timestamps.
        """
        canonical_obj = {
            "chat_id": str(chat_id),
            "message_id": str(message_id),
            "source_record_index": int(source_record_index),
            "source_sha256": str(source_sha256).lower().strip(),
        }
        canonical_bytes = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        hex_len = 32 if contract_version == "1.1.0" else 16
        return "ev_" + hashlib.sha256(canonical_bytes).hexdigest()[:hex_len]

    @staticmethod
    def derive_observation_id(
        observation_text: str,
        evidence_refs: List[str],
        origin: str = "synthetic_manual_annotation",
        contract_version: str = "1.0.0",
    ) -> str:
        """
        Derive deterministic, collision-resistant observation ID from text, sorted refs, and origin.
        - v1.0.0 produces 16 hex chars (64-bit entropy): 'obs_' + sha256[:16]
        - v1.1.0 produces 32 hex chars (128-bit entropy): 'obs_' + sha256[:32]
        Invariant: Never uses random UUIDs or runtime timestamps.
        """
        canonical_obj = {
            "evidence_refs": sorted(str(ref) for ref in evidence_refs),
            "origin": str(origin).strip(),
            "text": str(observation_text).strip(),
        }
        canonical_bytes = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        hex_len = 32 if contract_version == "1.1.0" else 16
        return "obs_" + hashlib.sha256(canonical_bytes).hexdigest()[:hex_len]

    def _validate_path_security(self, path: pathlib.Path) -> Tuple[bool, Optional[str]]:
        """Validate path stays strictly within canonical project root and never accesses tg_save."""
        resolved = path.resolve()
        if not resolved.is_relative_to(self.project_root):
            return False, f"Path '{resolved}' traverses outside the canonical project root '{self.project_root}'."

        parts = [p.lower() for p in resolved.parts]
        if "tg_save" in parts:
            return False, f"Security Boundary Violation: Path '{resolved}' accesses quarantined directory 'tg_save'."

        return True, None

    def verify_source_dataset(
        self,
        messages_jsonl_path: pathlib.Path,
        manifest_path: Optional[pathlib.Path] = None,
        require_manifest: bool = False,
    ) -> Tuple[bool, List[str], List[Dict[str, Any]]]:
        """
        FR-05 & FR-06 Provenance Validation:
        1. Validate file existence and security boundary.
        2. Verify SHA-256 matches manifest (if provided or required).
        3. Parse each record strictly; fail-closed on malformed JSON.
        4. Check mandatory 4-tuple identity fields and reject within-chat duplicate message IDs.
        5. Verify that source_sha256 in records matches dataset source_sha256 in manifest.
        """
        errors: List[str] = []
        messages: List[Dict[str, Any]] = []

        is_safe, sec_err = self._validate_path_security(messages_jsonl_path)
        if not is_safe:
            return False, [sec_err or "Security violation"], []

        if not messages_jsonl_path.exists() or not messages_jsonl_path.is_file():
            return False, [f"Input messages file not found: {messages_jsonl_path}"], []

        raw_bytes = messages_jsonl_path.read_bytes()
        if len(raw_bytes) == 0:
            return False, ["Input messages file is empty (0 bytes)."], []

        actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        manifest_output_sha: Optional[str] = None
        manifest_source_sha: Optional[str] = None

        # Check manifest integrity
        if manifest_path is not None:
            is_man_safe, man_sec_err = self._validate_path_security(manifest_path)
            if not is_man_safe:
                return False, [man_sec_err or "Manifest security violation"], []

            if not manifest_path.exists() or not manifest_path.is_file():
                return False, [f"Manifest file not found: {manifest_path}"], []

            try:
                manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest_output_sha = manifest_data.get("output_sha256_messages_jsonl")
                manifest_source_sha = manifest_data.get("source_sha256")

                if manifest_output_sha and manifest_output_sha.lower() != actual_sha256.lower():
                    errors.append(
                        f"Checksum mismatch for messages.jsonl: manifest expects {manifest_output_sha}, actual is {actual_sha256}"
                    )
            except Exception as exc:
                errors.append(f"Failed to parse manifest: {exc}")
        elif require_manifest:
            return False, ["Manifest is strictly required by policy but not provided."], []

        # Parse messages.jsonl lines
        seen_chat_messages: Set[Tuple[str, str]] = set()
        decoded_text = raw_bytes.decode("utf-8")
        lines = decoded_text.splitlines()

        if len(lines) == 0:
            return False, ["Input messages dataset contains zero records."], []

        for line_no, line in enumerate(lines, 1):
            line_str = line.strip()
            if not line_str:
                continue

            try:
                record = json.loads(line_str)
            except json.JSONDecodeError as exc:
                errors.append(f"Line {line_no} malformed JSON: {exc}")
                continue

            # Verify mandatory 4-tuple fields
            src_sha = record.get("source_sha256")
            chat_id = record.get("chat_id")
            msg_id = record.get("message_id")
            rec_idx = record.get("source_record_index")

            if not src_sha or not re.match(r"^[a-fA-F0-9]{64}$", str(src_sha)):
                errors.append(f"Line {line_no} invalid source_sha256: {src_sha}")
            elif manifest_source_sha and str(src_sha).lower() != manifest_source_sha.lower():
                # Tampered source record check (E14-13)
                errors.append(f"Line {line_no} record source_sha256 does not match dataset manifest source_sha256: {src_sha}")

            if chat_id is None:
                errors.append(f"Line {line_no} missing chat_id")
            if msg_id is None:
                errors.append(f"Line {line_no} missing message_id")
            if rec_idx is None or not isinstance(rec_idx, int) or rec_idx < 0:
                errors.append(f"Line {line_no} invalid source_record_index: {rec_idx}")

            key = (str(chat_id), str(msg_id))
            if key in seen_chat_messages:
                errors.append(f"Duplicate message_id '{msg_id}' in chat '{chat_id}' at line {line_no}")
            seen_chat_messages.add(key)

            messages.append(record)

        if len(errors) > 0:
            return False, errors, messages

        return True, [], messages

    def create_evidence_anchors_from_messages(
        self,
        messages: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Create verified EvidenceAnchor objects from normalized messages.
        Preserves exact Russian, Ukrainian, and Surzhyk text and emojis unaltered (FR-06).
        Enforces collision detection and rejection (FR-04).
        """
        anchors: List[Dict[str, Any]] = []
        seen_evidence_ids: Dict[str, Dict[str, Any]] = {}

        for msg in messages:
            src_sha = msg["source_sha256"]
            chat_id = msg["chat_id"]
            msg_id = msg["message_id"]
            rec_idx = msg["source_record_index"]
            msg_type = msg.get("message_type", "unsupported")

            # Determine text representation and excerpt
            text_plain = msg.get("text_plain")
            text_raw = msg.get("text_raw")

            if text_plain is not None and len(str(text_plain)) > 0:
                text_rep = "text_plain"
                excerpt: Optional[str] = str(text_plain)
            elif text_raw is not None and (isinstance(text_raw, str) or isinstance(text_raw, list)):
                text_rep = "text_raw"
                excerpt = json.dumps(text_raw, ensure_ascii=False) if isinstance(text_raw, list) else str(text_raw)
            else:
                text_rep = "structural_envelope"
                excerpt = None

            ev_id = self.derive_evidence_id(
                source_sha256=src_sha,
                chat_id=chat_id,
                message_id=msg_id,
                source_record_index=rec_idx,
                contract_version=self.contract_version,
            )

            # FR-04: Explicit collision and duplicate detection
            if ev_id in seen_evidence_ids:
                prev_ref = seen_evidence_ids[ev_id]["source_ref"]
                raise ValueError(
                    f"Evidence ID collision or duplicate detected for '{ev_id}'. "
                    f"Existing: {prev_ref}, New: {chat_id}:{msg_id}:{rec_idx}"
                )

            anchor = {
                "contract_version": self.contract_version,
                "evidence_id": ev_id,
                "source_ref": {
                    "source_sha256": src_sha,
                    "chat_id": chat_id,
                    "message_id": msg_id,
                    "source_record_index": rec_idx,
                },
                "message_type": msg_type,
                "excerpt": excerpt,
                "text_representation": text_rep,
                "availability_status": EvidenceAvailabilityStatus.AVAILABLE.value,
                "provenance": {
                    "created_by_task": self.task_id,
                    "schema_version": self.schema_version,
                },
            }
            anchors.append(anchor)
            seen_evidence_ids[ev_id] = anchor

        return anchors

    def evaluate_structural_predicate(
        self,
        category: ObservationCategory,
        observation: Dict[str, Any],
        referenced_anchors: List[Dict[str, Any]],
        normalized_messages_by_anchor: Dict[str, Dict[str, Any]],
    ) -> Tuple[bool, Optional[str]]:
        """
        FR-03: Evaluate deterministic, binary-verifiable predicate for structural observation categories.
        Returns (is_satisfied, error_reason).
        """
        if category == ObservationCategory.UNVERIFIED_FREE_TEXT:
            # Free text is not machine verified; predicate is not applicable for elevation to VERIFIED
            return False, "Free-text observations cannot be verified by structural predicate."

        if category == ObservationCategory.MESSAGE_TEXT_PRESENT:
            # Verify that every referenced anchor has actual text excerpt
            for ea in referenced_anchors:
                excerpt = ea.get("excerpt")
                if excerpt is None or len(str(excerpt).strip()) == 0:
                    return False, f"Referenced anchor '{ea['evidence_id']}' contains no text excerpt."
            return True, None

        if category == ObservationCategory.REPLY_REFERENCE_PRESENT:
            # Verify that the message is a reply to another message
            for ea in referenced_anchors:
                ev_id = ea["evidence_id"]
                msg = normalized_messages_by_anchor.get(ev_id)
                if not msg or msg.get("reply_to_message_id") is None:
                    return False, f"Referenced message for anchor '{ev_id}' does not contain a reply reference."
            return True, None

        if category == ObservationCategory.MEDIA_REFERENCE_PRESENT:
            # Verify that the message contains media metadata
            for ea in referenced_anchors:
                ev_id = ea["evidence_id"]
                msg = normalized_messages_by_anchor.get(ev_id)
                msg_type = ea.get("message_type")
                has_media = msg_type in ["media", "photo", "voice_message", "video_file"] or (
                    msg and msg.get("media_type") is not None
                )
                if not has_media:
                    return False, f"Referenced message for anchor '{ev_id}' contains no media reference."
            return True, None

        if category == ObservationCategory.EXPLICIT_TIME_MENTION:
            # F15-02 / FR-03: Verify unambiguous explicit clock time mention within message text.
            # Metadata timestamps (timestamp_utc, date_unixtime) DO NOT prove author text mention.
            time_pattern = re.compile(r"\b(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?\b")
            target_token = observation.get("time_mention") or observation.get("quoted_text")

            for ea in referenced_anchors:
                excerpt = str(ea.get("excerpt") or "")
                if not excerpt.strip():
                    return False, f"Referenced anchor '{ea['evidence_id']}' contains no textual content for time mention."

                matches = time_pattern.findall(excerpt)
                if not matches:
                    return False, f"No explicit unambiguous clock time mention found in anchor '{ea['evidence_id']}' excerpt."

                if target_token:
                    tok_str = str(target_token).strip()
                    if not time_pattern.search(tok_str):
                        return False, f"Specified time token '{tok_str}' is not a valid unambiguous clock time format."
                    if tok_str not in excerpt:
                        return False, f"Specified time token '{tok_str}' not found in anchor '{ea['evidence_id']}' excerpt."
            return True, None

        if category == ObservationCategory.STRUCTURAL_METADATA_PRESENT:
            # Verify structural envelope presence (e.g. service message or valid chat metadata)
            for ea in referenced_anchors:
                if ea.get("text_representation") != "structural_envelope" and ea.get("message_type") != "service":
                    return False, f"Referenced anchor '{ea['evidence_id']}' is not a structural envelope."
            return True, None

        if category == ObservationCategory.NAMED_ENTITY_MENTION:
            # Verify named token presence in excerpt
            required_entity = observation.get("named_entity")
            if not required_entity:
                return False, "NAMED_ENTITY_MENTION category requires 'named_entity' field in observation."
            for ea in referenced_anchors:
                excerpt = str(ea.get("excerpt") or "")
                if required_entity.lower() not in excerpt.lower():
                    return False, f"Named entity '{required_entity}' not found in anchor '{ea['evidence_id']}' excerpt."
            return True, None

        return False, f"Unknown observation category: {category}"

    def validate_observation(
        self,
        observation: Dict[str, Any],
        verified_evidence_map: Dict[str, Dict[str, Any]],
        normalized_messages_by_anchor: Optional[Dict[str, Dict[str, Any]]] = None,
        return_trust_status: bool = False,
    ) -> Any:
        """
        Validate an Observation object under FR-02, FR-03, FR-06, FR-07, and FR-11:
        1. Required fields presence and types.
        2. Non-empty evidence_refs.
        3. Cross-chat reference isolation: prevent cross-chat substitution (FR-07).
        4. Quote integrity validation: exact character-for-character quote match (FR-06).
        5. Structural policy & predicate evaluation: separate reference validity from claim validity (FR-02).
        6. Policy guards against unsupported analytical/clinical claims (FR-11).
        
        Returns:
            If return_trust_status is False (default): (is_valid, error_list)
            If return_trust_status is True: (is_valid, error_list, trust_status_dict)
        """
        errors: List[str] = []
        trust_status = {
            "source_reference_status": SourceReferenceStatus.UNRESOLVED.value,
            "quote_integrity_status": QuoteIntegrityStatus.NOT_APPLICABLE.value,
            "claim_verification_status": ClaimVerificationStatus.CLAIM_UNVERIFIED.value,
        }

        # 1. Structure check
        req_fields = [
            "contract_version",
            "observation_id",
            "observation_text",
            "evidence_refs",
            "observation_origin",
            "provenance",
        ]
        for f in req_fields:
            if f not in observation:
                errors.append(f"Missing required observation field: '{f}'")

        if len(errors) > 0:
            trust_status["source_reference_status"] = SourceReferenceStatus.INVALID.value
            trust_status["claim_verification_status"] = ClaimVerificationStatus.REJECTED.value
            observation["source_reference_status"] = trust_status["source_reference_status"]
            observation["quote_integrity_status"] = trust_status["quote_integrity_status"]
            observation["claim_verification_status"] = trust_status["claim_verification_status"]
            if return_trust_status:
                return False, errors, trust_status
            return False, errors

        obs_text = str(observation.get("observation_text", "")).strip()
        if not obs_text:
            errors.append("Observation text cannot be empty.")

        # 2. FR-11 Policy Guard against unsupported claims (Regex filter as secondary defense)
        for pat in self.FORBIDDEN_CLAIM_PATTERNS:
            if pat.search(obs_text):
                errors.append(
                    f"Unsupported analytical claim rejected by policy guard (pattern: '{pat.pattern}'): '{obs_text}'"
                )
                trust_status["claim_verification_status"] = ClaimVerificationStatus.REJECTED.value

        # 3. Evidence references resolution & Cross-Chat Isolation (FR-07, E14-09)
        refs = observation.get("evidence_refs")
        referenced_anchors: List[Dict[str, Any]] = []

        if not isinstance(refs, list) or len(refs) == 0:
            errors.append("Observation must contain non-empty 'evidence_refs' array.")
            trust_status["source_reference_status"] = SourceReferenceStatus.INVALID.value
        else:
            first_chat_id = None
            declared_chat_id = observation.get("chat_id")

            for ref in refs:
                if ref not in verified_evidence_map:
                    errors.append(f"Referenced evidence_id '{ref}' does not exist in verified evidence dataset.")
                    trust_status["source_reference_status"] = SourceReferenceStatus.INVALID.value
                else:
                    anchor = verified_evidence_map[ref]
                    referenced_anchors.append(anchor)
                    # Safely handle mock anchors in tests that might not have full source_ref
                    source_ref = anchor.get("source_ref", {}) if isinstance(anchor, dict) else {}
                    anchor_chat = source_ref.get("chat_id")

                    if anchor_chat is not None:
                        # Cross-chat consistency within observation
                        if first_chat_id is None:
                            first_chat_id = anchor_chat
                        elif str(first_chat_id) != str(anchor_chat):
                            errors.append(
                                f"Cross-chat substitution rejected: evidence_refs mix chat '{first_chat_id}' and '{anchor_chat}'."
                            )
                            trust_status["source_reference_status"] = SourceReferenceStatus.INVALID.value

                        # Check against declared observation chat_id if provided
                        if declared_chat_id is not None and str(declared_chat_id) != str(anchor_chat):
                            errors.append(
                                f"Cross-chat reference substitution detected: observation chat '{declared_chat_id}' does not match evidence anchor chat '{anchor_chat}'."
                            )
                            trust_status["source_reference_status"] = SourceReferenceStatus.INVALID.value

            if trust_status["source_reference_status"] != SourceReferenceStatus.INVALID.value:
                trust_status["source_reference_status"] = SourceReferenceStatus.VALID.value

        # 4. Quote Integrity Check (FR-06, E14-07, E14-08)
        quoted_text = observation.get("quoted_text")
        if quoted_text is not None and len(referenced_anchors) > 0:
            quote_str = str(quoted_text)
            matches_any = False
            for ea in referenced_anchors:
                excerpt = str(ea.get("excerpt") or "")
                # Exact unaltered quote match
                if quote_str in excerpt or quote_str == excerpt:
                    matches_any = True
                    break
            if matches_any:
                trust_status["quote_integrity_status"] = QuoteIntegrityStatus.MATCH.value
            else:
                errors.append(
                    f"Quote integrity mismatch: quoted text '{quote_str}' does not match referenced source excerpt."
                )
                trust_status["quote_integrity_status"] = QuoteIntegrityStatus.MISMATCH.value

        # 5. Structural Observation Category & Predicate Verification (FR-02, FR-03)
        cat_str = observation.get("observation_category")
        category: Optional[ObservationCategory] = None
        if cat_str is not None:
            try:
                category = ObservationCategory(str(cat_str))
            except ValueError:
                errors.append(f"Unsupported observation category: '{cat_str}'")
                trust_status["claim_verification_status"] = ClaimVerificationStatus.REJECTED.value

        if category is not None and len(errors) == 0:
            if category == ObservationCategory.UNVERIFIED_FREE_TEXT:
                # FR-02: Valid reference does NOT mean verified analytical claim!
                trust_status["claim_verification_status"] = ClaimVerificationStatus.CLAIM_UNVERIFIED.value
            else:
                # Evaluate deterministic structural predicate
                is_pred_ok, pred_err = self.evaluate_structural_predicate(
                    category=category,
                    observation=observation,
                    referenced_anchors=referenced_anchors,
                    normalized_messages_by_anchor=normalized_messages_by_anchor or {},
                )
                if is_pred_ok:
                    trust_status["claim_verification_status"] = ClaimVerificationStatus.VERIFIED.value
                else:
                    errors.append(f"Structural observation predicate failed for category '{category.value}': {pred_err}")
                    trust_status["claim_verification_status"] = ClaimVerificationStatus.REJECTED.value
        elif category is None and len(errors) == 0:
            # Legacy observation without category remains unverified claim
            trust_status["claim_verification_status"] = ClaimVerificationStatus.CLAIM_UNVERIFIED.value

        # 6. Check observation ID matches deterministic derivation
        if len(errors) == 0 and isinstance(refs, list):
            expected_id = self.derive_observation_id(
                observation_text=obs_text,
                evidence_refs=refs,
                origin=observation.get("observation_origin", "synthetic_manual_annotation"),
                contract_version=observation.get("contract_version", self.contract_version),
            )
            actual_id = observation.get("observation_id")
            if actual_id != expected_id:
                errors.append(f"Observation ID mismatch: expected '{expected_id}', got '{actual_id}'")

        # Invariant: Any validation error forces claim_verification_status to REJECTED (fail-closed)
        if len(errors) > 0:
            trust_status["claim_verification_status"] = ClaimVerificationStatus.REJECTED.value

        # Update observation dictionary
        observation["source_reference_status"] = trust_status["source_reference_status"]
        observation["quote_integrity_status"] = trust_status["quote_integrity_status"]
        observation["claim_verification_status"] = trust_status["claim_verification_status"]
        if "verification_status" not in observation:
            observation["verification_status"] = trust_status["claim_verification_status"]

        is_valid = (len(errors) == 0)
        if return_trust_status:
            return is_valid, errors, trust_status
        return is_valid, errors

    @classmethod
    def adapt_legacy_observation(
        cls,
        legacy_obs: Dict[str, Any],
        verified_evidence_map: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        F15-03 / FR-07: Explicitly adapt a legacy Contract Version 1.0.0 observation into 
        a compliant Version 1.1.0 observation without silent claim elevation.
        
        Guarantees:
        - Preserves legacy observation_id (16-hex), observation_text, and evidence_refs.
        - Sets source_reference_status based on reference validity (VALID if all exist).
        - Sets quote_integrity_status (NOT_APPLICABLE if no quote).
        - Strictly assigns claim_verification_status = CLAIM_UNVERIFIED. Legacy 
          verification_status: 'VERIFIED' is NEVER elevated to claim_verification_status = 'VERIFIED'
          without an evaluated structural category predicate.
        - Records adaptation metadata in provenance.
        """
        adapted = dict(legacy_obs)
        refs = adapted.get("evidence_refs", [])
        
        if verified_evidence_map is not None:
            all_valid = len(refs) > 0 and all(ref in verified_evidence_map for ref in refs)
            adapted["source_reference_status"] = SourceReferenceStatus.VALID.value if all_valid else SourceReferenceStatus.INVALID.value
        else:
            adapted["source_reference_status"] = SourceReferenceStatus.VALID.value if refs else SourceReferenceStatus.UNRESOLVED.value
            
        adapted["quote_integrity_status"] = QuoteIntegrityStatus.NOT_APPLICABLE.value
        
        # Invariant: Legacy observation without evaluated predicate remains CLAIM_UNVERIFIED under v1.1.0
        adapted["claim_verification_status"] = ClaimVerificationStatus.CLAIM_UNVERIFIED.value
        adapted["contract_version"] = "1.1.0"
        
        prov = dict(adapted.get("provenance", {}))
        prov["schema_version"] = "1.1.0"
        adapted["provenance"] = prov
        
        return adapted

    def run_synthetic_pilot(
        self,
        normalized_jsonl_path: pathlib.Path,
        raw_observations: List[Dict[str, Any]],
        output_dir: pathlib.Path,
        manifest_path: Optional[pathlib.Path] = None,
        simulate_write_failure_on: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Execute full synthetic evidence pilot:
        1. Verify normalized source dataset and manifest.
        2. Generate evidence anchors with collision detection.
        3. Validate candidate observations with multi-axis trust model.
        4. Deterministically and atomically write output artifacts:
           - evidence.jsonl
           - observations.jsonl
           - manifest.json
           - validation.json
        5. Handles partial publication failure (FR-10): guarantees atomic rollback and no false COMPLETED.
        """
        is_out_safe, out_sec_err = self._validate_path_security(output_dir)
        if not is_out_safe:
            raise PermissionError(out_sec_err or "Output directory outside canonical root")

        output_dir.mkdir(parents=True, exist_ok=True)
        evidence_file = output_dir / "evidence.jsonl"
        observations_file = output_dir / "observations.jsonl"
        manifest_file = output_dir / "manifest.json"
        validation_file = output_dir / "validation.json"

        # Overwrite protection
        if not self.overwrite:
            for target_f in [evidence_file, observations_file, manifest_file, validation_file]:
                if target_f.exists():
                    raise FileExistsError(f"Output file '{target_f}' exists and overwrite=False.")

        # Step 1: Verify source dataset
        is_ds_valid, ds_errors, messages = self.verify_source_dataset(
            messages_jsonl_path=normalized_jsonl_path,
            manifest_path=manifest_path,
        )

        all_errors: List[str] = list(ds_errors)
        records_read = len(messages)

        # Step 2: Create Evidence Anchors
        evidence_anchors: List[Dict[str, Any]] = []
        evidence_map: Dict[str, Dict[str, Any]] = {}
        messages_by_anchor: Dict[str, Dict[str, Any]] = {}

        if is_ds_valid:
            try:
                evidence_anchors = self.create_evidence_anchors_from_messages(messages)
                for ea, msg in zip(evidence_anchors, messages):
                    ev_id = ea["evidence_id"]
                    evidence_map[ev_id] = ea
                    messages_by_anchor[ev_id] = msg
            except ValueError as ve:
                all_errors.append(f"Evidence generation error: {ve}")

        # Step 3: Validate observations
        validated_observations: List[Dict[str, Any]] = []
        records_rejected = 0

        for idx, obs_input in enumerate(raw_observations):
            obs_text = obs_input.get("observation_text", "")
            refs = obs_input.get("evidence_refs", [])
            origin = obs_input.get("observation_origin", "synthetic_manual_annotation")

            obs_obj = dict(obs_input)
            obs_obj["contract_version"] = obs_input.get("contract_version", self.contract_version)
            obs_obj["observation_origin"] = origin
            obs_obj["provenance"] = {
                "created_by_task": self.task_id,
                "schema_version": self.schema_version,
            }
            if "observation_id" not in obs_obj:
                obs_obj["observation_id"] = self.derive_observation_id(
                    observation_text=obs_text,
                    evidence_refs=refs,
                    origin=origin,
                    contract_version=obs_obj["contract_version"],
                )

            is_obs_valid, obs_errors, trust_status = self.validate_observation(
                observation=obs_obj,
                verified_evidence_map=evidence_map,
                normalized_messages_by_anchor=messages_by_anchor,
                return_trust_status=True,
            )

            # Assign multi-axis trust fields
            obs_obj["source_reference_status"] = trust_status["source_reference_status"]
            obs_obj["quote_integrity_status"] = trust_status["quote_integrity_status"]
            obs_obj["claim_verification_status"] = trust_status["claim_verification_status"]

            # Set verification_status matching claim_verification_status / legacy compatibility
            if self.contract_version == "1.0.0" and is_obs_valid:
                obs_obj["verification_status"] = ObservationVerificationStatus.VERIFIED.value
            elif trust_status["claim_verification_status"] == ClaimVerificationStatus.VERIFIED.value:
                obs_obj["verification_status"] = ObservationVerificationStatus.VERIFIED.value
            elif trust_status["claim_verification_status"] == ClaimVerificationStatus.CLAIM_UNVERIFIED.value:
                obs_obj["verification_status"] = ObservationVerificationStatus.CLAIM_UNVERIFIED.value
            else:
                obs_obj["verification_status"] = ObservationVerificationStatus.REJECTED.value

            if is_obs_valid:
                validated_observations.append(obs_obj)
            else:
                records_rejected += 1
                for err in obs_errors:
                    all_errors.append(f"Observation {idx} rejected: {err}")

        # Step 4: Deterministic Atomic Publication with Failure Recovery (FR-10)
        tmp_files: List[pathlib.Path] = []
        try:
            # 4.1 evidence.jsonl
            tmp_evidence = output_dir / "evidence.jsonl.tmp"
            tmp_files.append(tmp_evidence)
            with open(tmp_evidence, "w", encoding="utf-8") as f_out:
                for ea in sorted(evidence_anchors, key=lambda x: (str(x["source_ref"]["chat_id"]), x["source_ref"]["source_record_index"])):
                    f_out.write(json.dumps(ea, ensure_ascii=False, sort_keys=True) + "\n")
            if simulate_write_failure_on == "evidence.jsonl":
                raise IOError("Simulated publication I/O failure on evidence.jsonl")

            # 4.2 observations.jsonl
            tmp_obs = output_dir / "observations.jsonl.tmp"
            tmp_files.append(tmp_obs)
            with open(tmp_obs, "w", encoding="utf-8") as f_out:
                for obs in sorted(validated_observations, key=lambda x: x["observation_id"]):
                    f_out.write(json.dumps(obs, ensure_ascii=False, sort_keys=True) + "\n")
            if simulate_write_failure_on == "observations.jsonl":
                raise IOError("Simulated publication I/O failure on observations.jsonl")

            # Compute preliminary hashes from temp files
            evidence_sha256 = hashlib.sha256(tmp_evidence.read_bytes()).hexdigest()
            observations_sha256 = hashlib.sha256(tmp_obs.read_bytes()).hexdigest()

            # 4.3 manifest.json
            src_file_rel = (
                str(normalized_jsonl_path.relative_to(self.project_root))
                if normalized_jsonl_path.is_relative_to(self.project_root)
                else normalized_jsonl_path.name
            )
            manifest_data = {
                "contract_version": self.contract_version,
                "created_by_task": self.task_id,
                "evidence_anchors_count": len(evidence_anchors),
                "observations_count": len(validated_observations),
                "output_sha256_evidence_jsonl": evidence_sha256,
                "output_sha256_observations_jsonl": observations_sha256,
                "records_read": records_read,
                "records_rejected": records_rejected,
                "schema_version": self.schema_version,
                "source_messages_file": src_file_rel,
            }
            tmp_manifest = output_dir / "manifest.json.tmp"
            tmp_files.append(tmp_manifest)
            with open(tmp_manifest, "w", encoding="utf-8") as f_out:
                json.dump(manifest_data, f_out, ensure_ascii=False, indent=2, sort_keys=True)
            if simulate_write_failure_on == "manifest.json":
                raise IOError("Simulated publication I/O failure on manifest.json")

            # 4.4 validation.json
            validation_status = "COMPLETED" if len(all_errors) == 0 else "PARTIAL_REJECTIONS"
            validation_data = {
                "contract_version": self.contract_version,
                "errors": all_errors,
                "evidence_anchors_created": len(evidence_anchors),
                "observations_validated": len(validated_observations),
                "records_read": records_read,
                "records_rejected": records_rejected,
                "status": validation_status,
            }
            tmp_val = output_dir / "validation.json.tmp"
            tmp_files.append(tmp_val)
            with open(tmp_val, "w", encoding="utf-8") as f_out:
                json.dump(validation_data, f_out, ensure_ascii=False, indent=2, sort_keys=True)
            if simulate_write_failure_on == "validation.json":
                raise IOError("Simulated publication I/O failure on validation.json")

            # Atomically rename all files into place
            tmp_evidence.replace(evidence_file)
            tmp_obs.replace(observations_file)
            tmp_manifest.replace(manifest_file)
            tmp_val.replace(validation_file)

        except Exception as exc:
            # FR-10: Clean up temp files on publication failure; never publish partial COMPLETED
            for tf in tmp_files:
                if tf.exists():
                    try:
                        tf.unlink()
                    except Exception:
                        pass
            return {
                "status": "FAILED",
                "error": f"Publication failure: {exc}",
                "records_read": records_read,
                "evidence_anchors_created": len(evidence_anchors),
                "observations_validated": len(validated_observations),
                "records_rejected": records_rejected,
                "output_files": {},
                "sha256": {},
                "errors": all_errors + [f"Publication failure: {exc}"],
            }

        return {
            "status": validation_status,
            "records_read": records_read,
            "evidence_anchors_created": len(evidence_anchors),
            "observations_validated": len(validated_observations),
            "records_rejected": records_rejected,
            "output_files": {
                "evidence_jsonl": str(evidence_file),
                "observations_jsonl": str(observations_file),
                "manifest_json": str(manifest_file),
                "validation_json": str(validation_file),
            },
            "sha256": {
                "evidence_jsonl": evidence_sha256,
                "observations_jsonl": observations_sha256,
            },
            "errors": all_errors,
        }
