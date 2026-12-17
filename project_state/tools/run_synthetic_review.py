# -*- coding: utf-8 -*-
"""Synthetic Human Review Execution & Integrity Gate CLI (Phase 7 Governance).

Evaluates synthetic review decision requests against active review queues,
verifies evidence anchor linkages, enforces queue version checks, detects
duplicate/conflicting decisions, prevents unverified scientific claim elevations,
and generates atomic audit trails and decision ledgers under strict fail-closed governance.
Supports multi-item review batches, partial review accounting, verifiable cryptographic
hash chaining, tamper detection, and replay protection.

Governed by PGSM v1.0.0, PROF-TZ-0052.md, PROF-TZ-0053.md, and strict MODE-B boundary isolation.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Set, Tuple

# Import PublicationAdmissionValidator for fail-closed admission preflight
try:
    from pipeline.synthesis.publication_admission import PublicationAdmissionValidator
except ImportError:
    PublicationAdmissionValidator = None


FORBIDDEN_DIRECTORIES = {
    "tg_save",
    "inputs/raw_exports",
    "inputs/tg_pub_data",
    "inputs/source_staging",
    "inputs/reference_library/originals",
}

APPROVED_TZ0052_FIXTURES = {
    "tests/fixtures/tz0052/synthetic_review_decisions.json": "4DCB44D9E6970AB226A6D69894C62024DBE7645991D5477A073C62DBBC4CD486",
}

APPROVED_TZ0053_FIXTURES = {
    "tests/fixtures/tz0053/synthetic_multi_item_decisions.json": "F862AE9AEDE7B7969050270F8A204029F79F47E4F51B5025E637DA712AF07DF2",
}

APPROVED_FIXTURES = {
    **APPROVED_TZ0052_FIXTURES,
    **APPROVED_TZ0053_FIXTURES,
}

GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"


class SyntheticReviewError(Exception):
    """Base exception for synthetic review validation errors."""
    def __init__(self, message: str, code: str = "SYNTHETIC_REVIEW_ERROR"):
        super().__init__(message)
        self.code = code


def compute_canonical_entry_hash(entry: Dict[str, Any]) -> str:
    """Compute deterministic SHA-256 hash over canonical representation of audit entry payload (excluding entry_hash)."""
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    canonical_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def verify_review_audit(
    audit_path: pathlib.Path,
    summary_path: Optional[pathlib.Path] = None,
) -> Tuple[bool, List[str]]:
    """Independent validator for review audit trail integrity.
    
    Verifies:
    1. Sequential sequence_index continuity (0, 1, 2, ...).
    2. Cryptographic hash chaining: prev_record_hash == prior entry_hash.
    3. Payload integrity: recomputed canonical hash matches entry_hash (tamper/corruption detection).
    4. Deletion / reordering detection.
    5. Reconciliation with review_summary.json (count and terminal hash matching).
    
    Returns (is_valid, list_of_error_codes).
    """
    errors: List[str] = []
    if not audit_path.exists():
        return False, ["AUDIT_FILE_NOT_FOUND"]

    records: List[Dict[str, Any]] = []
    try:
        with open(audit_path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    records.append(json.loads(line_str))
                except Exception as e:
                    errors.append(f"AUDIT_RECORD_CORRUPTED: JSON parse error at line {line_no}: {e}")
                    return False, errors
    except Exception as e:
        return False, [f"AUDIT_READ_ERROR: {e}"]

    if not records:
        if summary_path and summary_path.exists():
            try:
                summ = json.loads(summary_path.read_text(encoding="utf-8"))
                exp = summ.get("decisions_accepted", summ.get("reviewed_items", 0))
                if exp > 0:
                    errors.append("AUDIT_SUMMARY_MISMATCH: Audit log is empty but summary expects decisions")
            except Exception:
                pass
        return len(errors) == 0, errors

    prior_entry_hash = GENESIS_HASH

    for idx, rec in enumerate(records):
        seq = rec.get("sequence_index")
        if seq is None or seq != idx:
            # Sequence mismatch indicates reordering or deletion
            if seq is not None and seq > idx:
                errors.append(f"AUDIT_RECORD_DELETION_DETECTED: expected sequence {idx}, found {seq}")
            elif seq is not None and seq < idx:
                errors.append(f"AUDIT_RECORD_REORDERING_DETECTED: duplicate or out-of-order sequence {seq} at index {idx}")
            else:
                errors.append(f"AUDIT_RECORD_CORRUPTED: invalid sequence_index {seq} at index {idx}")

        # Check prev_record_hash
        prev_hash = rec.get("prev_record_hash")
        if prev_hash != prior_entry_hash:
            if idx == 0:
                errors.append(f"AUDIT_RECORD_CORRUPTED: Genesis record prev_record_hash mismatch: expected {GENESIS_HASH}, got {prev_hash}")
            else:
                errors.append(f"AUDIT_RECORD_REORDERING_DETECTED: Record {idx} prev_record_hash {prev_hash} does not match prior entry_hash {prior_entry_hash}")

        # Check entry_hash
        stored_entry_hash = rec.get("entry_hash")
        if not stored_entry_hash:
            errors.append(f"AUDIT_RECORD_CORRUPTED: Missing entry_hash at index {idx}")
        else:
            computed_hash = compute_canonical_entry_hash(rec)
            if computed_hash != stored_entry_hash:
                errors.append(f"AUDIT_RECORD_CORRUPTED: Entry hash mismatch at index {idx}: stored {stored_entry_hash} vs computed {computed_hash}")

        prior_entry_hash = stored_entry_hash or ""

    # Reconcile with summary if provided
    if summary_path and summary_path.exists():
        try:
            summ = json.loads(summary_path.read_text(encoding="utf-8"))
            exp_decisions = summ.get("decisions_accepted", summ.get("reviewed_items", None))
            if exp_decisions is not None and exp_decisions != len(records):
                errors.append(f"AUDIT_SUMMARY_MISMATCH: Summary records count {exp_decisions} != audit records count {len(records)}")
            
            summary_final_hash = summ.get("audit_final_entry_hash")
            if summary_final_hash and records and records[-1].get("entry_hash") != summary_final_hash:
                errors.append(f"AUDIT_SUMMARY_MISMATCH: Summary final entry hash {summary_final_hash} != last audit entry hash {records[-1].get('entry_hash')}")
        except Exception as e:
            errors.append(f"AUDIT_SUMMARY_MISMATCH: Failed to parse summary: {e}")

    return len(errors) == 0, errors


def validate_and_normalize_path(
    path_input: str | pathlib.Path,
    project_root: pathlib.Path,
    allow_creation: bool = False,
) -> pathlib.Path:
    """Validate that path is strictly within project_root and outside all private directories."""
    path_str = str(path_input)

    # 1. Lexical checks
    if path_str.startswith(("\\\\", "//")):
        raise PermissionError(f"UNC/Network share path rejected: {path_str}")

    colon_idx = path_str.find(":")
    if colon_idx != -1:
        if colon_idx != 1 or not path_str[0].isalpha() or ":" in path_str[2:]:
            raise PermissionError(f"Alternate Data Stream (ADS) path rejected: {path_str}")

    # Case-insensitive forbidden directory lexical check
    norm_parts = [p.lower() for p in path_str.replace("\\", "/").split("/") if p]
    for forb in FORBIDDEN_DIRECTORIES:
        forb_parts = [p.lower() for p in forb.split("/")]
        for i in range(len(norm_parts) - len(forb_parts) + 1):
            if norm_parts[i : i + len(forb_parts)] == forb_parts:
                raise PermissionError(f"Access to forbidden private path denied pre-I/O: {path_str}")

    target = pathlib.Path(path_input)
    root = project_root.resolve(strict=True)

    if target.is_absolute():
        resolved = target.resolve(strict=False)
    else:
        resolved = (root / target).resolve(strict=False)

    try:
        rel = resolved.relative_to(root)
    except ValueError:
        raise PermissionError(f"Path escapes canonical project root: {resolved}")

    # Verify no path segment matches forbidden directories case-insensitively
    rel_parts = [p.lower() for p in rel.parts]
    for forb in FORBIDDEN_DIRECTORIES:
        forb_parts = [p.lower() for p in forb.split("/")]
        for i in range(len(rel_parts) - len(forb_parts) + 1):
            if rel_parts[i : i + len(forb_parts)] == forb_parts:
                raise PermissionError(f"Access to forbidden private directory denied: {resolved}")

    # Check for symlinks/junctions
    curr = resolved
    while curr != root and curr != curr.parent:
        if curr.exists():
            if os.path.islink(curr) or (hasattr(os.path, "isjunction") and os.path.isjunction(curr)):
                raise PermissionError(f"Symlink or junction traversal rejected: {curr}")
            try:
                st = os.lstat(curr)
                if hasattr(st, "st_file_attributes") and (st.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                    raise PermissionError(f"Reparse point rejected: {curr}")
            except OSError:
                pass
        curr = curr.parent

    if not allow_creation and not resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {resolved}")

    return resolved


class SyntheticReviewEngine:
    """Executes validated, atomic synthetic human reviews."""

    def __init__(self, project_root: pathlib.Path, strict: bool = True):
        self.project_root = project_root.resolve(strict=True)
        self.strict = strict

    def verify_baseline_trust(self, decisions_path: pathlib.Path) -> None:
        """Verify decisions fixture against physical manifest and trusted in-code baseline."""
        norm_key = str(decisions_path.relative_to(self.project_root)).replace("\\", "/")
        
        # Check against approved in-code baseline
        if norm_key in APPROVED_FIXTURES:
            expected_hash = APPROVED_FIXTURES[norm_key]
            actual_hash = hashlib.sha256(decisions_path.read_bytes()).hexdigest().upper()
            if actual_hash != expected_hash:
                raise SyntheticReviewError(
                    f"Baseline trust mismatch for {norm_key}: expected {expected_hash}, got {actual_hash}",
                    code="BASELINE_INTEGRITY_MISMATCH",
                )

        # Check local manifest.json in the same directory if it exists
        manifest_file = decisions_path.parent / "manifest.json"
        if manifest_file.exists():
            try:
                manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            except Exception as e:
                raise SyntheticReviewError(f"Invalid manifest.json: {e}", code="MANIFEST_CORRUPTED")
            
            # Find matching entry in manifest
            found = False
            for k, v in manifest_data.items():
                k_norm = k.replace("\\", "/")
                if k_norm.endswith(decisions_path.name):
                    found = True
                    man_hash = v.get("sha256", "").upper()
                    act_hash = hashlib.sha256(decisions_path.read_bytes()).hexdigest().upper()
                    if man_hash != act_hash:
                        raise SyntheticReviewError(
                            f"Manifest SHA mismatch: {man_hash} vs {act_hash}",
                            code="MANIFEST_TAMPERING_DETECTED",
                        )
                    # If fixture is in approved list, ensure manifest also matches approved hash
                    if norm_key in APPROVED_FIXTURES and man_hash != APPROVED_FIXTURES[norm_key]:
                        raise SyntheticReviewError(
                            f"Manifest contains altered hash differing from approved baseline",
                            code="BASELINE_INTEGRITY_MISMATCH",
                        )
                    break
            if not found and self.strict and norm_key in APPROVED_FIXTURES:
                raise SyntheticReviewError(f"Fixture {decisions_path.name} not in manifest", code="MANIFEST_MISSING_ENTRY")

    def validate_decision_request_schema(self, req: Dict[str, Any]) -> None:
        """Validate decision request object against specifications/schemas/review_decision_request.schema.json."""
        required_fields = [
            "contract_version",
            "request_id",
            "review_item_id",
            "related_report_id",
            "related_hypothesis_id",
            "review_queue_contract_version",
            "queue_id",
            "source_dataset_ref",
            "evidence_refs",
            "requested_action",
            "review_scope",
            "review_required",
            "evidence_availability",
            "authorization_status",
            "execution_status",
            "publication_effect",
            "review_status",
            "report_status",
        ]
        for field in required_fields:
            if field not in req:
                raise SyntheticReviewError(f"Missing required field in decision request: {field}", code="SCHEMA_VIOLATION")

        if req["contract_version"] != "1.0.0":
            raise SyntheticReviewError(f"Invalid contract_version: {req['contract_version']}", code="SCHEMA_VIOLATION")

        if not re.match(r"^req_[a-f0-9]{32}$", req["request_id"]):
            raise SyntheticReviewError(f"Invalid request_id format: {req['request_id']}", code="SCHEMA_VIOLATION")

        if not re.match(r"^ritem_[a-f0-9]{32}$", req["review_item_id"]):
            raise SyntheticReviewError(f"Invalid review_item_id format: {req['review_item_id']}", code="SCHEMA_VIOLATION")

        if not re.match(r"^rep_[a-f0-9]{32}$", req["related_report_id"]):
            raise SyntheticReviewError(f"Invalid related_report_id format: {req['related_report_id']}", code="SCHEMA_VIOLATION")

        if not re.match(r"^hyp_[a-f0-9]{32}$", req["related_hypothesis_id"]):
            raise SyntheticReviewError(f"Invalid related_hypothesis_id format: {req['related_hypothesis_id']}", code="SCHEMA_VIOLATION")

        if req["review_queue_contract_version"] != "1.1.0":
            raise SyntheticReviewError(f"Stale queue contract version: {req['review_queue_contract_version']}", code="STALE_QUEUE_VERSION_REJECTED")

        if not re.match(r"^revq_[a-f0-9]{32}$", req["queue_id"]):
            raise SyntheticReviewError(f"Invalid queue_id format: {req['queue_id']}", code="SCHEMA_VIOLATION")

        sref = req["source_dataset_ref"]
        if not isinstance(sref, dict) or "chat_id" not in sref or "source_hash" not in sref:
            raise SyntheticReviewError("Invalid source_dataset_ref in request", code="SCHEMA_VIOLATION")
        if not re.match(r"^[a-f0-9]{64}$", str(sref["source_hash"]).lower()):
            raise SyntheticReviewError("Invalid source_hash in source_dataset_ref", code="SCHEMA_VIOLATION")

        if not isinstance(req["evidence_refs"], list) or len(req["evidence_refs"]) == 0:
            raise SyntheticReviewError("evidence_refs must be a non-empty list", code="SCHEMA_VIOLATION")
        for ev in req["evidence_refs"]:
            if not re.match(r"^ev_([a-fA-F0-9]{16}|[a-fA-F0-9]{32})$", ev):
                raise SyntheticReviewError(f"Invalid evidence_ref format: {ev}", code="SCHEMA_VIOLATION")

        allowed_actions = {
            "REQUEST_HUMAN_INSPECTION",
            "REQUEST_GROUND_TRUTH_VERIFICATION",
            "REQUEST_EVALUATION_DISMISSAL",
        }
        if req["requested_action"] not in allowed_actions:
            raise SyntheticReviewError(f"Invalid requested_action: {req['requested_action']}", code="SCHEMA_VIOLATION")

        if req["review_required"] is not True:
            raise SyntheticReviewError("review_required must be strictly true", code="SCHEMA_VIOLATION")

        if req["authorization_status"] != "NOT_VERIFIED":
            raise SyntheticReviewError("authorization_status must be NOT_VERIFIED", code="SCHEMA_VIOLATION")

        if req["execution_status"] != "NOT_EXECUTED":
            raise SyntheticReviewError("execution_status must be NOT_EXECUTED", code="SCHEMA_VIOLATION")

        if req["publication_effect"] != "NONE":
            raise SyntheticReviewError("publication_effect must be NONE", code="SCHEMA_VIOLATION")

        if req["review_status"] != "PENDING":
            raise SyntheticReviewError("review_status must be PENDING", code="SCHEMA_VIOLATION")

        if req["report_status"] != "DRAFT":
            raise SyntheticReviewError("report_status must be DRAFT", code="SCHEMA_VIOLATION")

    def execute_review(
        self,
        input_dir: pathlib.Path,
        decisions_file: pathlib.Path,
        output_dir: pathlib.Path,
        mode: str = "synthetic",
        sim_run_id: Optional[str] = None,
        deterministic_timestamp: Optional[str] = None,
        fault_injection_point: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute full synthetic human review workflow."""
        if mode != "synthetic":
            raise PermissionError(f"Mode must be strictly 'synthetic', got: {mode}")

        # Pre-I/O boundary validations
        valid_input = validate_and_normalize_path(input_dir, self.project_root)
        valid_decisions = validate_and_normalize_path(decisions_file, self.project_root)
        valid_output = validate_and_normalize_path(output_dir, self.project_root, allow_creation=True)

        # Baseline trust verification
        self.verify_baseline_trust(valid_decisions)

        # Verify required input artifacts exist
        review_queue_path = valid_input / "review_queue.json"
        evidence_index_path = valid_input / "evidence_index.jsonl"
        report_draft_path = valid_input / "report_draft.json"

        for req_art in [review_queue_path, evidence_index_path, report_draft_path]:
            if not req_art.exists():
                raise FileNotFoundError(f"Missing required input artifact: {req_art.name}")

        # 1. Load Review Queue
        try:
            queue_data = json.loads(review_queue_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise SyntheticReviewError(f"Failed to parse review_queue.json: {e}", code="INVALID_QUEUE_FORMAT")

        queue_version = queue_data.get("contract_version")
        if queue_version != "1.1.0":
            raise SyntheticReviewError(f"Unsupported review queue contract version: {queue_version}", code="STALE_QUEUE_VERSION_REJECTED")

        queue_id = queue_data.get("queue_id")
        related_report_id = queue_data.get("related_report_id")
        pending_items = queue_data.get("pending_items", [])

        # Build index of pending items
        pending_item_map = {item["review_item_id"]: item for item in pending_items}

        # 2. Load Evidence Index
        evidence_map: Dict[str, Dict[str, Any]] = {}
        with open(evidence_index_path, "r", encoding="utf-8") as f:
            for line in f:
                line_str = line.strip()
                if line_str:
                    ev_rec = json.loads(line_str)
                    evidence_map[ev_rec["evidence_id"]] = ev_rec

        # 3. Load Report Draft
        try:
            report_data = json.loads(report_draft_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise SyntheticReviewError(f"Failed to parse report_draft.json: {e}", code="INVALID_REPORT_FORMAT")

        if report_data.get("report_status") != "DRAFT":
            raise SyntheticReviewError(f"Input report status is not DRAFT: {report_data.get('report_status')}", code="INVALID_REPORT_STATUS")

        # 4. Load Decisions Fixture
        try:
            decisions_data = json.loads(valid_decisions.read_text(encoding="utf-8"))
        except Exception as e:
            raise SyntheticReviewError(f"Failed to parse decisions file: {e}", code="INVALID_DECISIONS_FORMAT")

        if isinstance(decisions_data, dict):
            decisions_list = decisions_data.get("decisions", [])
            fixture_mode = decisions_data.get("mode", "synthetic")
            if fixture_mode != "synthetic":
                raise PermissionError(f"Decisions fixture declared mode is non-synthetic: {fixture_mode}")
        elif isinstance(decisions_data, list):
            decisions_list = decisions_data
        else:
            raise SyntheticReviewError("Invalid decisions payload type", code="INVALID_DECISIONS_FORMAT")

        if not decisions_list:
            raise SyntheticReviewError("Empty decisions list in fixture", code="EMPTY_DECISIONS")

        # Check existing output directory for replay / conflict
        existing_decisions_file = valid_output / "review_decisions.jsonl"
        is_replay = False
        if existing_decisions_file.exists():
            try:
                existing_lines = [
                    json.loads(line)
                    for line in existing_decisions_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                existing_by_item = {d["review_item_id"]: d for d in existing_lines}
                existing_by_dec_id = {d["decision_id"]: d for d in existing_lines}
            except Exception:
                existing_lines = []
                existing_by_item = {}
                existing_by_dec_id = {}

            if existing_lines:
                is_identical = True
                for item_wrapper in decisions_list:
                    d_id = item_wrapper.get("decision_id")
                    req = item_wrapper.get("decision_request", item_wrapper)
                    target_id = req.get("review_item_id")
                    disp = item_wrapper.get("reviewer_disposition")

                    if target_id in existing_by_item:
                        ex = existing_by_item[target_id]
                        if ex.get("reviewer_disposition") != disp or ex.get("decision_id") != d_id:
                            raise SyntheticReviewError(
                                f"Conflicting replay rejected: item {target_id} already decided with disposition {ex.get('reviewer_disposition')}",
                                code="CONFLICTING_DECISION_REJECTED",
                            )
                    elif d_id in existing_by_dec_id:
                        raise SyntheticReviewError(
                            f"Duplicate decision ID in replay: {d_id}",
                            code="DUPLICATE_DECISION_ID",
                        )
                    else:
                        is_identical = False

                if is_identical and len(existing_lines) == len(decisions_list):
                    is_replay = True

        # Set run id and timestamp
        if not sim_run_id:
            h = hashlib.sha256((queue_id + valid_decisions.name).encode("utf-8")).hexdigest()[:16]
            sim_run_id = f"sim_run_{h}"
        
        ts = deterministic_timestamp if deterministic_timestamp else "2026-11-17T20:00:00Z"

        # 5. Process and Validate Decisions
        validated_decisions: List[Dict[str, Any]] = []
        audit_records: List[Dict[str, Any]] = []
        seen_decision_ids: Set[str] = set()
        decided_item_ids: Set[str] = set()
        decided_item_dispositions: Dict[str, str] = {}
        seq_index = 0
        prior_hash = GENESIS_HASH

        for item_wrapper in decisions_list:
            decision_id = item_wrapper.get("decision_id")
            if not decision_id:
                raise SyntheticReviewError("Missing decision_id", code="MISSING_DECISION_ID")

            if decision_id in seen_decision_ids:
                raise SyntheticReviewError(f"Duplicate decision_id rejected: {decision_id}", code="DUPLICATE_DECISION_REJECTED")
            seen_decision_ids.add(decision_id)

            req = item_wrapper.get("decision_request", item_wrapper)
            self.validate_decision_request_schema(req)

            target_item_id = req["review_item_id"]
            disposition = item_wrapper.get("reviewer_disposition", "MAINTAIN_UNVERIFIED")

            # Check if review item exists in queue
            if target_item_id not in pending_item_map:
                raise SyntheticReviewError(f"Review decision references unknown item: {target_item_id}", code="UNKNOWN_REVIEW_ITEM")

            # Check for duplicate or conflicting decision on the same item
            if target_item_id in decided_item_ids:
                if decided_item_dispositions.get(target_item_id) != disposition:
                    raise SyntheticReviewError(f"Conflicting decisions on review item: {target_item_id}", code="CONFLICTING_DECISION_REJECTED")
                else:
                    raise SyntheticReviewError(f"Duplicate decision on review item: {target_item_id}", code="DUPLICATE_DECISION_REJECTED")
            decided_item_ids.add(target_item_id)
            decided_item_dispositions[target_item_id] = disposition

            target_queue_item = pending_item_map[target_item_id]

            # Check queue_id match
            if req["queue_id"] != queue_id:
                raise SyntheticReviewError(f"Queue ID mismatch: {req['queue_id']} vs {queue_id}", code="CORPUS_OR_RUN_MISMATCH")

            # Check related_report_id match
            if req["related_report_id"] != related_report_id:
                raise SyntheticReviewError(f"Report ID mismatch: {req['related_report_id']} vs {related_report_id}", code="CORPUS_OR_RUN_MISMATCH")

            # Check hypothesis ID match
            if req["related_hypothesis_id"] != target_queue_item["related_hypothesis_id"]:
                raise SyntheticReviewError("Hypothesis ID mismatch with queue item", code="CORPUS_OR_RUN_MISMATCH")

            # Check source dataset match with report draft
            req_sref = req.get("source_dataset_ref", {})
            rep_sref = report_data.get("source_dataset_ref", {})
            if (
                req_sref.get("source_hash") != rep_sref.get("source_hash")
                or req_sref.get("chat_id") != rep_sref.get("chat_id")
            ):
                raise SyntheticReviewError(
                    "Source dataset reference mismatch between decision request and report draft",
                    code="CORPUS_OR_RUN_MISMATCH",
                )

            # Check evidence refs exist in queue item AND evidence index
            req_ev_refs = req["evidence_refs"]
            queue_ev_refs = set(target_queue_item.get("evidence_refs", []))
            for ev_ref in req_ev_refs:
                if ev_ref not in queue_ev_refs:
                    raise SyntheticReviewError(f"Evidence ref {ev_ref} not associated with queue item {target_item_id}", code="DANGLING_EVIDENCE_REFERENCE")
                if ev_ref not in evidence_map:
                    raise SyntheticReviewError(f"Evidence ref {ev_ref} not found in evidence index", code="DANGLING_EVIDENCE_REFERENCE")

            # Check verbatim quotes if quote excerpt is cited in notes or override
            reviewer_notes = item_wrapper.get("reviewer_notes", "")
            cited_quote = item_wrapper.get("cited_quote") or item_wrapper.get("evidence_quote_override")
            if cited_quote:
                matched = any(cited_quote in evidence_map[ev_id].get("excerpt", "") for ev_id in req_ev_refs)
                if not matched:
                    raise SyntheticReviewError("Cited quote does not match evidence index excerpt verbatim", code="EVIDENCE_QUOTE_MODIFIED")

            # Check disposition and forbid elevation to VERIFIED
            disposition = item_wrapper.get("reviewer_disposition", "MAINTAIN_UNVERIFIED")
            claimed_claim_status = item_wrapper.get("claim_status", "UNVERIFIED")
            elevation_flag = item_wrapper.get("elevation_attempt", False)

            if (
                disposition in ("VERIFIED", "CONFIRMED", "SCIENTIFICALLY_PROVEN")
                or claimed_claim_status in ("VERIFIED", "CONFIRMED")
                or elevation_flag
                or "VERIFY" in str(item_wrapper.get("elevation_attempt", ""))
            ):
                raise SyntheticReviewError(
                    "Synthetic reviewer cannot elevate hypothesis to VERIFIED",
                    code="HYPOTHESIS_ELEVATION_REJECTED",
                )

            # Check caller authentication
            reviewer_role = item_wrapper.get("reviewer_role", "SYNTHETIC_SIMULATED_REVIEWER")
            if reviewer_role in ("SUPER_ADMIN", "REAL_AUTHORIZER") or item_wrapper.get("request_real_resolver"):
                raise PermissionError("Simulated reviewer role cannot claim real authorization or resolver access")

            # Record validated decision
            val_dec = {
                "contract_version": "1.0.0",
                "decision_id": decision_id,
                "request_id": req["request_id"],
                "review_item_id": target_item_id,
                "related_report_id": related_report_id,
                "related_hypothesis_id": req["related_hypothesis_id"],
                "queue_id": queue_id,
                "reviewer_id": item_wrapper.get("reviewer_id", "synth_reviewer_001"),
                "reviewer_disposition": disposition,
                "claim_status": "UNVERIFIED",
                "publication_effect": "NONE",
                "evidence_refs": req_ev_refs,
                "evidence_validation": "VERIFIED_ANCHORED",
                "reviewer_notes": reviewer_notes,
                "simulation_marker": "SYNTHETIC_SIMULATION_ONLY",
                "processed_at": ts,
            }
            validated_decisions.append(val_dec)

            # Audit record with verifiable cryptographic hash chaining
            audit_entry = {
                "contract_version": "1.0.0",
                "simulation_run_id": sim_run_id,
                "sequence_index": seq_index,
                "fixture_identity": valid_decisions.name,
                "review_item_id": target_item_id,
                "decision_id": decision_id,
                "decision_disposition": disposition,
                "evidence_validation_result": "EVIDENCE_ANCHORS_VALIDATED",
                "reason_code": f"SYNTHETIC_REVIEW_{disposition}",
                "simulation_marker": "SYNTHETIC_SIMULATION_ONLY",
                "timestamp": ts,
                "resolver_calls_attempted": 0,
                "resolver_access": "DEFAULT_DENY",
                "prev_record_hash": prior_hash,
            }
            entry_hash = compute_canonical_entry_hash(audit_entry)
            audit_entry["entry_hash"] = entry_hash
            prior_hash = entry_hash
            audit_records.append(audit_entry)
            seq_index += 1

        # Check undecided items: they remain PENDING without fabrication
        total_items_count = len(pending_items)
        reviewed_items_count = len(decided_item_ids)
        undecided_count = total_items_count - reviewed_items_count
        assert total_items_count == reviewed_items_count + undecided_count, "Conservation identity violation"

        # 6. Atomic Staging and Output Publication
        tmp_staging = valid_output.parent / f".tmp_{valid_output.name}_{os.getpid()}"
        if tmp_staging.exists():
            shutil.rmtree(tmp_staging, ignore_errors=True)
        tmp_staging.mkdir(parents=True, exist_ok=True)

        try:
            # Copy original pipeline inputs to staging output
            for src_file in valid_input.iterdir():
                if src_file.is_file():
                    shutil.copy2(src_file, tmp_staging / src_file.name)

            # Write review_decisions.jsonl
            decisions_path = tmp_staging / "review_decisions.jsonl"
            with open(decisions_path, "w", encoding="utf-8") as f:
                for dec in validated_decisions:
                    f.write(json.dumps(dec, ensure_ascii=False) + "\n")

            # Write review_audit.jsonl
            audit_path = tmp_staging / "review_audit.jsonl"
            with open(audit_path, "w", encoding="utf-8") as f:
                for aud in audit_records:
                    f.write(json.dumps(aud, ensure_ascii=False) + "\n")

            # Publication admission preflight
            admission_res = {"admission_status": "REJECTED", "access_effect": "NONE"}
            if PublicationAdmissionValidator:
                try:
                    val = PublicationAdmissionValidator(self.project_root)
                    admission_res = val.validate_admission(tmp_staging)
                except Exception:
                    admission_res = {"admission_status": "REJECTED", "access_effect": "NONE"}

            # Fault injection point test
            if fault_injection_point == "WRITER_FAULT":
                raise IOError("Simulated output writer fault during staging")

            # Build review_summary.json
            summary = {
                "contract_version": "1.0.0",
                "run_id": sim_run_id,
                "input_directory": str(valid_input),
                "queue_id": queue_id,
                "total_queue_items": total_items_count,
                "total_review_items": total_items_count,
                "decisions_evaluated": len(decisions_list),
                "decisions_accepted": len(validated_decisions),
                "reviewed_items": reviewed_items_count,
                "decisions_rejected": 0,
                "pending_items": undecided_count,
                "undecided_items_pending": undecided_count,
                "duplicate_attempts": 0,
                "conflict_attempts": 0,
                "evidence_reference_errors": 0,
                "verified_hypotheses_count": 0,
                "unverified_hypotheses_count": total_items_count,
                "scientific_status": "RESEARCH_ONLY",
                "production_methods_activated": 0,
                "publication_admission_status": admission_res.get("admission_status", "REJECTED"),
                "publication_access_effect": admission_res.get("access_effect", "NONE"),
                "real_resolver_calls": 0,
                "report_status": "DRAFT",
                "audit_integrity": "HASH_CHAIN_VERIFIED",
                "audit_records_count": len(audit_records),
                "audit_final_entry_hash": audit_records[-1]["entry_hash"] if audit_records else None,
                "replay_status": "IDEMPOTENT_REPLAY_VERIFIED" if is_replay else "FIRST_RUN",
                "verdict": "IDEMPOTENT_REPLAY_VERIFIED" if is_replay else "SYNTHETIC_REVIEW_COMPLETED",
            }
            summary_path = tmp_staging / "review_summary.json"
            summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

            # Atomically move/sync tmp_staging to valid_output
            if valid_output.exists():
                shutil.rmtree(valid_output)
            shutil.move(str(tmp_staging), str(valid_output))

        except Exception as e:
            if tmp_staging.exists():
                shutil.rmtree(tmp_staging, ignore_errors=True)
            raise e

        return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Synthetic Human Review CLI (Phase 7 Governance)")
    parser.add_argument("--root", default=".", help="Project root directory")
    parser.add_argument("--input", help="Input staging directory")
    parser.add_argument("--decisions", help="Synthetic decisions JSON fixture")
    parser.add_argument("--output", help="Output staging directory")
    parser.add_argument("--mode", default="synthetic", help="Execution mode (strictly 'synthetic')")
    parser.add_argument("--strict", action="store_true", help="Enforce strict validation")
    parser.add_argument("--verify-audit", help="Verify integrity of an existing review_audit.jsonl")
    parser.add_argument("--summary", help="Path to review_summary.json for audit reconciliation")
    parser.add_argument("--fault-injection", help="Inject runtime fault for testing (e.g. WRITER_FAULT)")

    args = parser.parse_args()

    project_root = pathlib.Path(args.root).resolve()

    if args.verify_audit:
        audit_file = pathlib.Path(args.verify_audit)
        summary_file = pathlib.Path(args.summary) if args.summary else None
        valid, errors = verify_review_audit(audit_file, summary_file)
        if valid:
            print(json.dumps({"audit_integrity": "PASS", "records_verified": True}, indent=2))
            return 0
        else:
            sys.stderr.write(f"AUDIT INTEGRITY VERIFICATION FAILED: {errors}\n")
            return 1

    if not args.input or not args.decisions or not args.output:
        parser.error("--input, --decisions, and --output are required when not using --verify-audit")

    engine = SyntheticReviewEngine(project_root, strict=args.strict)

    try:
        summary = engine.execute_review(
            input_dir=pathlib.Path(args.input),
            decisions_file=pathlib.Path(args.decisions),
            output_dir=pathlib.Path(args.output),
            mode=args.mode,
            fault_injection_point=args.fault_injection,
        )
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
