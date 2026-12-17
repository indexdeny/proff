# -*- coding: utf-8 -*-
"""Report Draft and Human Review Queue Builder (Phase 7 Foundation).

Assembles structured draft reports from verified structural observations and evidence
anchors without performing psychological inference or clinical diagnosis.
Quarantines unverified candidate hypotheses into a dedicated Human Review Queue.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


class ReportDraftBuilder:
    """Deterministic, fail-closed assembler for Phase 7 report drafts and review queues."""

    CONTRACT_VERSION = "1.0.0"
    SUPPORTED_EVIDENCE_VERSIONS = {"1.0.0", "1.1.0"}
    SUPPORTED_OBSERVATION_VERSIONS = {"1.0.0", "1.1.0"}
    SUPPORTED_HYPOTHESIS_VERSIONS = {"1.0.0"}
    SUPPORTED_REVIEW_QUEUE_VERSIONS = {"1.0.0", "1.1.0"}
    REVIEW_QUEUE_CONTRACT_VERSION = "1.1.0"
    POLICY_CONTRACT_VERSION = "1.0.0"

    def __init__(self, project_root: Optional[Path] = None) -> None:
        if project_root is None:
            self.project_root = Path(__file__).resolve().parent.parent.parent
        else:
            self.project_root = Path(project_root).resolve()

        self.report_schema_path = self.project_root / "specifications" / "schemas" / "report_draft.schema.json"
        self.review_queue_schema_path = self.project_root / "specifications" / "schemas" / "review_queue.schema.json"
        self.hypothesis_schema_path = self.project_root / "specifications" / "schemas" / "hypothesis.schema.json"
        self.publication_policy_schema_path = (
            self.project_root / "specifications" / "schemas" / "report_publication_policy.schema.json"
        )

    # =========================================================================
    # Deterministic Identifier Derivations & Policy Construction
    # =========================================================================

    @staticmethod
    def derive_policy_id(policy_name: str, scope: str, contract_version: str = "1.0.0") -> str:
        """Derive deterministic 128-bit policy ID with pol_ prefix."""
        payload = f"{contract_version}:{policy_name}:{scope}"
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
        return f"pol_{digest}"

    @classmethod
    def create_default_publication_policy(
        cls,
        policy_name: str = "PH07_Local_Synthetic_Draft_Policy",
        task_id: str = "TZ-0018",
    ) -> Dict[str, Any]:
        """Construct canonical Draft-07 compliant publication policy for PH-07 foundation."""
        policy_id = cls.derive_policy_id(policy_name, "LOCAL_SYNTHETIC", cls.POLICY_CONTRACT_VERSION)
        return {
            "contract_version": cls.POLICY_CONTRACT_VERSION,
            "policy_id": policy_id,
            "policy_name": policy_name,
            "publication_scope": "LOCAL_SYNTHETIC",
            "allowed_report_statuses": ["DRAFT"],
            "allowed_review_statuses": ["PENDING"],
            "allow_automated_approval": False,
            "allow_external_publication": False,
            "allow_human_decision_execution": False,
            "production_methods_activated": 0,
            "provenance": {
                "created_by_task": task_id,
                "governance_standard": "PGSM v1.0.0",
            },
        }

    @staticmethod
    def derive_report_id(chat_id: Any, source_hash: str, observation_ids: List[str]) -> str:
        """Derive deterministic 128-bit report ID from chat, source hash, and sorted observation IDs."""
        sorted_obs = sorted(observation_ids)
        payload = f"{chat_id}:{source_hash}:{','.join(sorted_obs)}"
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
        return f"rep_{digest}"

    @staticmethod
    def derive_queue_id(report_id: str, hypothesis_ids: List[str]) -> str:
        """Derive deterministic 128-bit queue ID from report ID and sorted hypothesis IDs."""
        sorted_hyps = sorted(hypothesis_ids)
        payload = f"{report_id}:{','.join(sorted_hyps)}"
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
        return f"revq_{digest}"

    @staticmethod
    def derive_review_item_id(queue_id: str, hypothesis_id: str) -> str:
        """Derive deterministic 128-bit review item ID from queue ID and hypothesis ID."""
        payload = f"{queue_id}:{hypothesis_id}"
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
        return f"ritem_{digest}"

    # =========================================================================
    # Ajv Schema Validation Helpers
    # =========================================================================

    def validate_schema(self, instance_data: Dict[str, Any], schema_path: Path) -> Tuple[bool, List[str]]:
        """Validate an instance against a Draft-07 schema via Node.js Ajv engine."""
        node_script = """
        const Ajv = require('ajv');
        const fs = require('fs');

        const schemaPath = process.argv[1];
        const instancePath = process.argv[2];

        const schema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
        const instance = JSON.parse(fs.readFileSync(instancePath, 'utf8'));

        const ajv = new Ajv({schemaId: 'auto', allErrors: true});
        const validate = ajv.compile(schema);
        const valid = validate(instance);

        const out = {
            isValid: !!valid,
            errors: (validate.errors || []).map(e => `${e.dataPath || 'root'} ${e.message}`)
        };
        console.log(JSON.stringify(out));
        """
        temp_dir = self.project_root / "outputs" / "reports"
        temp_dir.mkdir(parents=True, exist_ok=True)
        tmp_inst = temp_dir / f"tmp_schema_val_{hashlib.sha256(os.urandom(16)).hexdigest()[:8]}.json"
        tmp_inst.write_text(json.dumps(instance_data, ensure_ascii=False), encoding="utf-8")

        env = os.environ.copy()
        env["NODE_PATH"] = r"<LOCAL_PYTHON_RUNTIME> IDE\resources\app\node_modules"

        try:
            proc = subprocess.run(
                ["node", "-e", node_script, str(schema_path), str(tmp_inst)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
            )
            if proc.returncode != 0:
                return False, [f"Ajv process execution failed: {proc.stderr.strip()}"]

            res = json.loads(proc.stdout.strip())
            return res.get("isValid", False), res.get("errors", [])
        finally:
            if tmp_inst.exists():
                try:
                    tmp_inst.unlink()
                except OSError:
                    pass

    # =========================================================================
    # Assembly and Reference Validation
    # =========================================================================

    def assemble_report_and_queue(
        self,
        source_dataset_ref: Dict[str, Any],
        observations: List[Dict[str, Any]],
        hypotheses: Optional[List[Dict[str, Any]]] = None,
        evidence_anchors_by_id: Optional[Dict[str, Dict[str, Any]]] = None,
        normalized_messages_by_anchor: Optional[Dict[str, Dict[str, Any]]] = None,
        redaction_config: Optional[Dict[str, Any]] = None,
        evidence_contract_version: str = "1.1.0",
        observation_contract_version: str = "1.1.0",
        hypothesis_contract_version: str = "1.0.0",
        review_queue_contract_version: str = "1.1.0",
    ) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        """Assemble structured report draft and human review queue.

        Returns (report_draft, review_queue, validation_report).
        Fails closed with ValueError if critical reference or policy errors occur.
        """
        if hypotheses is None:
            hypotheses = []
        if evidence_anchors_by_id is None:
            evidence_anchors_by_id = {}
        if normalized_messages_by_anchor is None:
            normalized_messages_by_anchor = {}

        # 1. Version compatibility checks
        if evidence_contract_version not in self.SUPPORTED_EVIDENCE_VERSIONS:
            raise ValueError(f"UNSUPPORTED_CONTRACT_VERSION: Evidence version '{evidence_contract_version}' not supported.")
        if observation_contract_version not in self.SUPPORTED_OBSERVATION_VERSIONS:
            raise ValueError(f"UNSUPPORTED_CONTRACT_VERSION: Observation version '{observation_contract_version}' not supported.")
        if hypothesis_contract_version not in self.SUPPORTED_HYPOTHESIS_VERSIONS:
            raise ValueError(f"UNSUPPORTED_CONTRACT_VERSION: Hypothesis version '{hypothesis_contract_version}' not supported.")
        if review_queue_contract_version == "1.0.0":
            raise ValueError(
                "LEGACY_WRITE_DOWNGRADE_PROHIBITED: Review Queue Contract Version '1.0.0' is legacy read-only and prohibited for new publications. Only Contract Version '1.1.0' is permitted."
            )
        if review_queue_contract_version not in self.SUPPORTED_REVIEW_QUEUE_VERSIONS:
            raise ValueError(f"UNSUPPORTED_CONTRACT_VERSION: Review queue version '{review_queue_contract_version}' not supported.")

        expected_chat_id = source_dataset_ref.get("chat_id")
        expected_source_hash = source_dataset_ref.get("source_hash")
        if not expected_chat_id or not expected_source_hash:
            raise ValueError("source_dataset_ref must specify both 'chat_id' and 'source_hash'.")

        validation_errors: List[str] = []
        verified_report_obs: List[Dict[str, Any]] = []
        verified_obs_ids: List[str] = []

        # 2. Process observations
        # Redaction setup
        redaction_enabled = False
        redaction_method = "NONE"
        redacted_count = 0
        target_categories: List[str] = []
        token_replacements: Dict[str, str] = {}

        if redaction_config and redaction_config.get("enabled"):
            redaction_enabled = True
            redaction_method = redaction_config.get("method", "SYNTHETIC_EXPLICIT_TOKEN_MASK")
            target_categories = redaction_config.get("target_categories", [])
            token_replacements = redaction_config.get("token_replacements", {})

        seen_obs_ids: Set[str] = set()
        for obs in observations:
            obs_id = obs.get("observation_id", "")
            if not obs_id:
                validation_errors.append("Observation missing observation_id. Excluded.")
                continue

            # Duplicate observation detection (FR-06, E19-13)
            if obs_id in seen_obs_ids:
                validation_errors.append(f"DUPLICATE_OBSERVATION_ID: Observation '{obs_id}' is duplicated in input collection.")
                continue
            seen_obs_ids.add(obs_id)

            claim_status = obs.get("claim_verification_status") or obs.get("verification_status")

            # Invariant: Only VERIFIED observations may enter verified report section
            if claim_status != "VERIFIED":
                validation_errors.append(
                    f"Observation '{obs_id}' has non-verified claim status '{claim_status}'. Excluded from verified observations."
                )
                continue

            ev_refs = obs.get("evidence_refs", [])
            if not ev_refs:
                validation_errors.append(f"Observation '{obs_id}' has empty evidence_refs. Rejected.")
                continue

            # Verify evidence references
            obs_ev_valid = True
            first_anchor_text = ""
            for ev_id in ev_refs:
                # Evidence prefix namespace validation (FR-02, E19-06)
                if not isinstance(ev_id, str) or not re.match(r"^ev_([a-fA-F0-9]{16}|[a-fA-F0-9]{32})$", ev_id):
                    obs_ev_valid = False
                    validation_errors.append(
                        f"UNSUPPORTED_EVIDENCE_ID_PREFIX: Observation '{obs_id}' references invalid evidence ID '{ev_id}'. Prefix must be 'ev_'."
                    )
                    continue

                anchor = evidence_anchors_by_id.get(ev_id)
                if not anchor:
                    obs_ev_valid = False
                    validation_errors.append(f"Observation '{obs_id}' references missing evidence anchor '{ev_id}'.")
                    continue

                source_ref = anchor.get("source_ref", {})
                anchor_chat = source_ref.get("chat_id")
                anchor_hash = source_ref.get("source_sha256")

                # Cross-chat substitution check
                if anchor_chat != expected_chat_id:
                    obs_ev_valid = False
                    validation_errors.append(
                        f"Cross-chat contamination in observation '{obs_id}': anchor chat '{anchor_chat}' != report chat '{expected_chat_id}'."
                    )

                # Source hash match check
                if anchor_hash != expected_source_hash:
                    obs_ev_valid = False
                    validation_errors.append(
                        f"Source hash mismatch in observation '{obs_id}': anchor hash '{anchor_hash}' != report source '{expected_source_hash}'."
                    )

                # Quote verification check against normalized message
                norm_msg = normalized_messages_by_anchor.get(ev_id)
                if norm_msg:
                    raw_text = norm_msg.get("text_plain") or norm_msg.get("text_raw") or ""
                    if not first_anchor_text:
                        first_anchor_text = raw_text
                    # Check quoted_text if present in observation
                    quoted_text = obs.get("quoted_text")
                    if quoted_text and quoted_text not in raw_text:
                        obs_ev_valid = False
                        validation_errors.append(
                            f"Quote verification mismatch in observation '{obs_id}': quoted text '{quoted_text}' not in message."
                        )

            if not obs_ev_valid:
                continue

            # Apply display redaction to display_excerpt
            base_display_text = obs.get("quoted_text") or first_anchor_text or obs.get("observation_text", "")
            display_text = base_display_text
            obs_redacted = False

            if redaction_enabled and token_replacements:
                for target_token, mask in token_replacements.items():
                    if target_token in display_text:
                        # Count occurrences
                        count = display_text.count(target_token)
                        redacted_count += count
                        display_text = display_text.replace(target_token, mask)
                        obs_redacted = True

            verified_obs_ids.append(obs_id)
            verified_report_obs.append(
                {
                    "observation_id": obs_id,
                    "observation_category": obs.get("observation_category", "STRUCTURAL_METADATA_PRESENT"),
                    "observation_text": obs.get("observation_text", ""),
                    "evidence_refs": ev_refs,
                    "claim_verification_status": "VERIFIED",
                    "source_reference_status": "VALID",
                    "quote_integrity_status": "MATCH" if obs.get("quoted_text") else "NOT_APPLICABLE",
                    "display_excerpt": display_text,
                    "redaction_applied": obs_redacted,
                }
            )

        # 3. Process candidate hypotheses into review queue
        pending_items: List[Dict[str, Any]] = []
        pending_hyp_ids: List[str] = []

        report_id = self.derive_report_id(expected_chat_id, expected_source_hash, verified_obs_ids)

        for hyp in hypotheses:
            hyp_id = hyp.get("hypothesis_id", "")
            hyp_status = hyp.get("hypothesis_status")
            review_status = hyp.get("review_status")

            # Safety check: No hypothesis may claim to be VERIFIED or APPROVED
            if hyp_status != "UNVERIFIED":
                raise ValueError(
                    f"HYPOTHESIS_ELEVATION_REJECTED: Hypothesis '{hyp_id}' has invalid status '{hyp_status}'. "
                    f"Must be strictly UNVERIFIED."
                )
            if review_status != "PENDING":
                raise ValueError(
                    f"FAKE_REVIEW_APPROVAL_REJECTED: Hypothesis '{hyp_id}' has review_status '{review_status}'. "
                    f"Must be strictly PENDING."
                )

            # E17-04: Check basis observation references if supplied
            obs_refs = hyp.get("observation_refs") or hyp.get("basis_observations") or []
            for obs_ref in obs_refs:
                if obs_ref not in verified_obs_ids:
                    raise ValueError(
                        f"MISSING_OBSERVATION_REFERENCE: Hypothesis '{hyp_id}' references observation '{obs_ref}' "
                        f"which is not present in verified observations."
                    )

            # Check cross-chat in hypothesis evidence references
            for ev_entry in hyp.get("evidence_msgs", []):
                if ev_entry.get("chat_id") != expected_chat_id:
                    raise ValueError(
                        f"Cross-chat contamination in hypothesis '{hyp_id}': claimed chat '{ev_entry.get('chat_id')}' != report chat '{expected_chat_id}'."
                    )

            pending_hyp_ids.append(hyp_id)

        queue_id = self.derive_queue_id(report_id, pending_hyp_ids)

        for hyp in hypotheses:
            hyp_id = hyp.get("hypothesis_id", "")
            item_id = self.derive_review_item_id(queue_id, hyp_id)
            ev_ids = [e.get("evidence_id") for e in hyp.get("evidence_msgs", []) if e.get("evidence_id")]

            # Validate evidence prefix and anchor presence in hypothesis (FR-02, E19-06, E19-07)
            for ev_id in ev_ids:
                if not isinstance(ev_id, str) or not re.match(r"^ev_([a-fA-F0-9]{16}|[a-fA-F0-9]{32})$", ev_id):
                    raise ValueError(
                        f"UNSUPPORTED_EVIDENCE_ID_PREFIX: Hypothesis '{hyp_id}' references invalid evidence ID '{ev_id}'. Prefix must be 'ev_'."
                    )
                if evidence_anchors_by_id and ev_id not in evidence_anchors_by_id:
                    raise ValueError(
                        f"MISSING_EVIDENCE_ANCHOR: Hypothesis '{hyp_id}' references missing evidence anchor '{ev_id}'."
                    )

            item = {
                "review_item_id": item_id,
                "related_report_id": report_id,
                "related_hypothesis_id": hyp_id,
                "hypothesis_kind": hyp.get("hypothesis_kind", "COMMUNICATION_CONTEXT_CANDIDATE"),
                "review_required": True,
                "review_status": "PENDING",
                "evidence_refs": ev_ids,
            }
            # F18-02 / FR-07: In v1.1.0, candidate_text and review_basis are excluded (data minimization)
            # In legacy v1.0.0, they are retained for consumer compatibility
            if review_queue_contract_version == "1.0.0":
                item["candidate_text"] = hyp.get("hypothesis_text", "")
                item["review_basis"] = hyp.get("verification_basis", "Empirical external validation required")
            pending_items.append(item)

        # 4. Construct Report Draft object
        report_draft = {
            "contract_version": self.CONTRACT_VERSION,
            "report_id": report_id,
            "report_type": "STRUCTURAL_EVIDENCE_SUMMARY",
            "report_status": "DRAFT",
            "source_dataset_ref": {
                "chat_id": expected_chat_id,
                "source_hash": expected_source_hash,
                "source_file": source_dataset_ref.get("source_file", "normalized_messages.jsonl"),
                "message_count": source_dataset_ref.get("message_count", len(normalized_messages_by_anchor)),
            },
            "evidence_contract_version": evidence_contract_version,
            "observation_contract_version": observation_contract_version,
            "hypothesis_contract_version": hypothesis_contract_version,
            "verified_observations": verified_report_obs,
            "display_redaction": {
                "redaction_enabled": redaction_enabled,
                "redaction_method": redaction_method,
                "redacted_token_count": redacted_count,
                "target_categories": sorted(target_categories),
            },
            "limitations_and_uncertainty": {
                "ground_truth_status": "UNAVAILABLE",
                "alternatives_status": "NOT_ASSESSED" if not hypotheses else "CANDIDATES_IDENTIFIED",
                "structural_limitations": [
                    "Structural evidence is limited to observable communication metadata and literal text tokens.",
                    "No access to external ground truth, off-platform communication, or subjective participant intent.",
                ],
                "defensive_disclaimer": (
                    "INFORMATIONAL NOTICE: This structural summary reflects verified communication attributes only. "
                    "In accordance with project invariants and scientific standards, it does not establish intent, "
                    "honesty, deception, psychological traits, or clinical mental state."
                ),
            },
            "review_queue_ref": {
                "queue_id": queue_id,
                "pending_items_count": len(pending_items),
                "review_required": True,
                "review_status": "PENDING",
            },
        }

        # 5. Construct Review Queue object
        review_queue = {
            "contract_version": review_queue_contract_version,
            "queue_id": queue_id,
            "related_report_id": report_id,
            "total_pending_count": len(pending_items),
            "pending_items": pending_items,
        }

        # 6. Construct Validation Report with Full Coverage Accounting (FR-04)
        input_obs_count = len(observations)
        verified_obs_count = len(verified_report_obs)
        rejected_obs_count = input_obs_count - verified_obs_count
        input_hyp_count = len(hypotheses)
        pending_hyp_count = len(pending_items)
        rejected_hyp_count = input_hyp_count - pending_hyp_count

        validation_report = {
            "validation_status": "VALIDATED" if not validation_errors else "VALIDATION_WARNINGS",
            "input_observations_count": input_obs_count,
            "verified_observations_count": verified_obs_count,
            "rejected_observations_count": rejected_obs_count,
            "input_hypotheses_count": input_hyp_count,
            "pending_hypotheses_count": pending_hyp_count,
            "rejected_hypotheses_count": rejected_hyp_count,
            "validation_errors": validation_errors,
        }

        return report_draft, review_queue, validation_report

    def _write_file(self, path: Path, data: bytes) -> None:
        """Write bytes to file. Provides explicit injection hook for fault resilience testing."""
        path.write_bytes(data)

    # =========================================================================
    # Atomic Fail-Safe Publication & Transactional Hardening
    # =========================================================================

    def publish(
        self,
        output_dir: Path,
        report_draft: Dict[str, Any],
        review_queue: Dict[str, Any],
        validation_report: Optional[Dict[str, Any]] = None,
        overwrite: bool = False,
        strict_completeness: bool = True,
        publication_policy: Optional[Dict[str, Any]] = None,
        protected_mode: bool = False,
    ) -> Dict[str, Any]:
        """Publish report artifacts atomically with transactional rollback and completeness checks.

        Produces:
          - draft_report.json
          - review_queue.json
          - validation.json
          - manifest.json
          - publication_policy.json (optional)
        """
        if protected_mode:
            from pipeline.synthesis.case_storage import ProtectedStorageViolationError
            raise ProtectedStorageViolationError(
                "Plaintext ReportDraftBuilder.publish() is prohibited in protected mode; use publish_encrypted() (FR-75-06, E75-07)",
                code="LEGACY_PLAINTEXT_BYPASS_DENIED",
            )
        output_dir = Path(output_dir).resolve()

        if output_dir.exists() and (output_dir / "manifest.json").exists() and not overwrite:
            raise FileExistsError(
                f"Historical output protection: Output directory '{output_dir}' already contains a completed manifest."
            )

        # 1. Pre-publication Schema Validation
        rep_valid, rep_errors = self.validate_schema(report_draft, self.report_schema_path)
        if not rep_valid:
            raise ValueError(f"Report draft schema validation failed: {rep_errors}")

        rev_valid, rev_errors = self.validate_schema(review_queue, self.review_queue_schema_path)
        if not rev_valid:
            raise ValueError(f"Review queue schema validation failed: {rev_errors}")

        if review_queue.get("contract_version") == "1.0.0":
            raise ValueError(
                "LEGACY_WRITE_DOWNGRADE_PROHIBITED: Cannot publish review queue with legacy Contract Version '1.0.0'. Only Contract Version '1.1.0' is permitted for publication."
            )

        if publication_policy is not None:
            pol_valid, pol_errors = self.validate_schema(publication_policy, self.publication_policy_schema_path)
            if not pol_valid:
                raise ValueError(f"Publication policy schema validation failed: {pol_errors}")

        if validation_report is None:
            input_obs = len(report_draft.get("verified_observations", []))
            validation_report = {
                "validation_status": "VALIDATED",
                "input_observations_count": input_obs,
                "verified_observations_count": input_obs,
                "rejected_observations_count": 0,
                "input_hypotheses_count": len(review_queue.get("pending_items", [])),
                "pending_hypotheses_count": len(review_queue.get("pending_items", [])),
                "rejected_hypotheses_count": 0,
                "validation_errors": [],
            }

        # 2. Strict Completeness Check (FR-03, F18-03, E18-08, FR-06, E19-15)
        rejected_obs = validation_report.get("rejected_observations_count", 0)
        val_errors = validation_report.get("validation_errors", [])
        if rejected_obs > 0 or len(val_errors) > 0:
            raise ValueError(
                f"STRICT_PUBLICATION_FAILED: Cannot publish incomplete dataset. "
                f"Rejected observations: {rejected_obs}, Validation errors: {val_errors}"
            )

        # Coverage count integrity check (FR-04, E18-09)
        inp_obs = validation_report.get("input_observations_count", 0)
        ver_obs = validation_report.get("verified_observations_count", 0)
        rej_obs = validation_report.get("rejected_observations_count", 0)
        if inp_obs != (ver_obs + rej_obs):
            raise ValueError(
                f"COVERAGE_COUNT_MISMATCH: Input observations count ({inp_obs}) does not match "
                f"sum of verified ({ver_obs}) and rejected ({rej_obs})."
            )

        # 3. Stage files in temporary directory adjacent to output_dir for atomic volume move
        parent_dir = output_dir.parent
        parent_dir.mkdir(parents=True, exist_ok=True)
        token = hashlib.sha256(os.urandom(8)).hexdigest()[:8]
        staging_dir = parent_dir / f".stage_{output_dir.name}_{token}"
        backup_dir = parent_dir / f".backup_{output_dir.name}_{token}"
        staging_dir.mkdir(parents=True, exist_ok=True)

        try:
            report_path = staging_dir / "draft_report.json"
            queue_path = staging_dir / "review_queue.json"
            val_path = staging_dir / "validation.json"
            manifest_path = staging_dir / "manifest.json"

            report_bytes = json.dumps(report_draft, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")
            queue_bytes = json.dumps(review_queue, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")
            val_bytes = json.dumps(validation_report, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")

            self._write_file(report_path, report_bytes)
            self._write_file(queue_path, queue_bytes)
            self._write_file(val_path, val_bytes)

            file_checksums = {
                "draft_report.json": hashlib.sha256(report_bytes).hexdigest(),
                "review_queue.json": hashlib.sha256(queue_bytes).hexdigest(),
                "validation.json": hashlib.sha256(val_bytes).hexdigest(),
            }

            if publication_policy is not None:
                policy_path = staging_dir / "publication_policy.json"
                policy_bytes = json.dumps(publication_policy, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")
                self._write_file(policy_path, policy_bytes)
                file_checksums["publication_policy.json"] = hashlib.sha256(policy_bytes).hexdigest()

            manifest_obj = {
                "contract_version": self.CONTRACT_VERSION,
                "report_id": report_draft.get("report_id"),
                "queue_id": review_queue.get("queue_id"),
                "input_dataset_ref": report_draft.get("source_dataset_ref"),
                "artifact_counts": {
                    "verified_observations": len(report_draft.get("verified_observations", [])),
                    "pending_review_items": len(review_queue.get("pending_items", [])),
                },
                "coverage_counts": {
                    "input_observations_count": inp_obs,
                    "verified_observations_count": ver_obs,
                    "rejected_observations_count": rej_obs,
                },
                "file_checksums": file_checksums,
                "validation_status": "VALIDATED" if not val_errors else "VALIDATION_WARNINGS",
                "serialization": "canonical_utf8_sorted_indent2",
            }
            manifest_bytes = json.dumps(manifest_obj, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")
            self._write_file(manifest_path, manifest_bytes)

            # 4. Transactional Promotion into target directory with automatic rollback
            def _atomic_replace(src: Path, dst: Path) -> None:
                max_attempts = 5 if sys.platform == "win32" else 1
                for attempt in range(max_attempts):
                    try:
                        os.replace(str(src), str(dst))
                        return
                    except (PermissionError, OSError) as pe:
                        if sys.platform == "win32" and attempt < max_attempts - 1:
                            time.sleep(0.05 * (attempt + 1))
                        else:
                            raise pe

            if output_dir.exists():
                _atomic_replace(output_dir, backup_dir)
                try:
                    _atomic_replace(staging_dir, output_dir)
                    shutil.rmtree(backup_dir, ignore_errors=True)
                except Exception as promote_err:
                    if not output_dir.exists() and backup_dir.exists():
                        try:
                            _atomic_replace(backup_dir, output_dir)
                        except Exception:
                            pass
                    raise promote_err
            else:
                _atomic_replace(staging_dir, output_dir)

            return manifest_obj
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

    def publish_encrypted(
        self,
        output_dir: Path,
        report_draft: Dict[str, Any],
        review_queue: Dict[str, Any],
        case_storage_adapter: Any,
        case_id: str,
        principal_id: str,
        session_token: Optional[str] = None,
        custom_ttl_seconds: Optional[int] = None,
        validation_report: Optional[Dict[str, Any]] = None,
        publication_policy: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Publish report artifacts into authenticated encrypted case storage envelopes (TZ-0074).

        Persists:
          - draft_report.enc.json
          - review_queue.enc.json
          - validation.enc.json
          - manifest.json (contains non-sensitive metadata only)
        """
        if case_storage_adapter is None:
            from pipeline.synthesis.case_storage import ProtectedStorageViolationError
            raise ProtectedStorageViolationError(
                "Protected storage adapter required for publish_encrypted() (E75-09)",
                code="STORAGE_ADAPTER_REQUIRED",
            )

        output_dir = Path(output_dir).resolve()
        output_dir.mkdir(parents=True, exist_ok=True)

        # 1. Pre-publication Schema Validation
        rep_valid, rep_errors = self.validate_schema(report_draft, self.report_schema_path)
        if not rep_valid:
            raise ValueError(f"Report draft schema validation failed: {rep_errors}")

        rev_valid, rev_errors = self.validate_schema(review_queue, self.review_queue_schema_path)
        if not rev_valid:
            raise ValueError(f"Review queue schema validation failed: {rev_errors}")

        if validation_report is None:
            input_obs = len(report_draft.get("verified_observations", []))
            validation_report = {
                "validation_status": "VALIDATED",
                "input_observations_count": input_obs,
                "verified_observations_count": input_obs,
                "rejected_observations_count": 0,
                "input_hypotheses_count": len(review_queue.get("pending_items", [])),
                "pending_hypotheses_count": len(review_queue.get("pending_items", [])),
                "rejected_hypotheses_count": 0,
                "validation_errors": [],
            }

        # 2. Store via EncryptedCaseStorageAdapter (zero plaintext files on disk!)
        env_report = case_storage_adapter.store_artifact(
            case_id=case_id,
            artifact_id="draft_report",
            artifact_type="REPORT_DRAFT",
            payload=report_draft,
            principal_id=principal_id,
            session_token=session_token,
            custom_ttl_seconds=custom_ttl_seconds,
        )

        env_queue = case_storage_adapter.store_artifact(
            case_id=case_id,
            artifact_id="review_queue",
            artifact_type="REVIEW_PACKET",
            payload=review_queue,
            principal_id=principal_id,
            session_token=session_token,
            custom_ttl_seconds=custom_ttl_seconds,
        )

        env_val = case_storage_adapter.store_artifact(
            case_id=case_id,
            artifact_id="validation",
            artifact_type="REPORT_DRAFT",
            payload=validation_report,
            principal_id=principal_id,
            session_token=session_token,
            custom_ttl_seconds=custom_ttl_seconds,
        )

        manifest_obj = {
            "contract_version": self.CONTRACT_VERSION,
            "storage_mode": "ENCRYPTED_AEAD",
            "algorithm": "AES-256-GCM",
            "case_id": case_id,
            "report_id": report_draft.get("report_id"),
            "queue_id": review_queue.get("queue_id"),
            "encrypted_artifacts": [
                env_report.to_dict(),
                env_queue.to_dict(),
                env_val.to_dict(),
            ],
            "validation_status": "VALIDATED",
        }

        # Write non-sensitive manifest
        manifest_path = output_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest_obj, indent=2, ensure_ascii=False), encoding="utf-8")
        return manifest_obj

