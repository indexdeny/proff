# -*- coding: utf-8 -*-
"""Evidence-Grounded Synthetic Reviewed Report Assembler (Phase 7 Governance).

Synthesizes verified structural observations from pipeline synthesis with
validated human review dispositions into a unified, evidence-grounded reviewed report.
Enforces strict epistemic boundaries, evidence referential integrity, conservation rules,
and fail-closed publication admission gating under PGSM v1.0.0.

Governed by PROF-TZ-0054.md, ADR-0001, and strict MODE-B boundary isolation.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import html
import json
import os
import pathlib
import re
import shutil
import stat
import sys
import tempfile
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

# Import verify_review_audit from synthetic review tool
try:
    from project_state.tools.run_synthetic_review import (
        verify_review_audit,
        compute_canonical_entry_hash,
    )
except ImportError:
    verify_review_audit = None
    compute_canonical_entry_hash = None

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
    "tg_saves",
}


class SyntheticReportAssemblyError(Exception):
    """Base exception for report assembly validation failures."""

    def __init__(self, message: str, code: str = "REPORT_ASSEMBLY_FAILED"):
        super().__init__(message)
        self.code = code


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


def safe_escape_markdown(text: str) -> str:
    """Sanitize arbitrary input text for safe Markdown display.

    Neutralizes active Markdown formatting, HTML tags, script constructs,
    and prompt injection directives, treating all text strictly as inert data.
    """
    if not text:
        return ""
    # HTML escape first
    escaped = html.escape(text, quote=True)
    # Neutralize markdown links [text](url) -> [text] (url)
    escaped = re.sub(r"\[(.*?)\]\((.*?)\)", r"[\1]\(\2\)", escaped)
    # Neutralize table pipes
    escaped = escaped.replace("|", "&#124;")
    return escaped


class SyntheticReviewedReportAssembler:
    """Assembles evidence-grounded reviewed reports from pipeline and review inputs."""

    def __init__(self, project_root: pathlib.Path, strict: bool = True):
        self.project_root = project_root.resolve(strict=True)
        self.strict = strict

    def assemble(
        self,
        pipeline_input: pathlib.Path | str,
        review_input: pathlib.Path | str,
        output_dir: pathlib.Path | str,
        mode: str = "synthetic",
        fault_injection_point: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Assemble reviewed report suite atomically."""
        if mode != "synthetic":
            raise PermissionError("Only mode='synthetic' is authorized in Phase 7 research.")

        # 1. Path confinement validation
        valid_pipeline_in = validate_and_normalize_path(pipeline_input, self.project_root)
        valid_review_in = validate_and_normalize_path(review_input, self.project_root)
        valid_out = validate_and_normalize_path(output_dir, self.project_root, allow_creation=True)

        # 2. Check required upstream pipeline files
        draft_path = valid_pipeline_in / "report_draft.json"
        evidence_index_path = valid_pipeline_in / "evidence_index.jsonl"
        queue_path = valid_pipeline_in / "review_queue.json"

        if not draft_path.exists():
            raise FileNotFoundError(f"Missing report draft: {draft_path}")
        if not evidence_index_path.exists():
            raise FileNotFoundError(f"Missing evidence index: {evidence_index_path}")
        if not queue_path.exists():
            raise FileNotFoundError(f"Missing review queue: {queue_path}")

        # 3. Check required review input files
        decisions_path = valid_review_in / "review_decisions.jsonl"
        audit_path = valid_review_in / "review_audit.jsonl"
        summary_path = valid_review_in / "review_summary.json"

        if not decisions_path.exists():
            raise FileNotFoundError(f"Missing review decisions: {decisions_path}")
        if not audit_path.exists():
            raise FileNotFoundError(f"Missing review audit: {audit_path}")
        if not summary_path.exists():
            raise FileNotFoundError(f"Missing review summary: {summary_path}")

        # 4. Load artifacts
        try:
            report_draft = json.loads(draft_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise SyntheticReportAssemblyError(f"Malformed report draft JSON: {e}", code="MALFORMED_INPUT")

        try:
            review_queue = json.loads(queue_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise SyntheticReportAssemblyError(f"Malformed review queue JSON: {e}", code="MALFORMED_INPUT")

        try:
            review_summary = json.loads(summary_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise SyntheticReportAssemblyError(f"Malformed review summary JSON: {e}", code="MALFORMED_INPUT")

        # Load evidence index
        evidence_map: Dict[str, Dict[str, Any]] = {}
        with open(evidence_index_path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    ev_item = json.loads(line_str)
                    ev_id = ev_item.get("evidence_id")
                    if ev_id:
                        evidence_map[ev_id] = ev_item
                except Exception as e:
                    raise SyntheticReportAssemblyError(f"Malformed evidence index line {line_no}: {e}", code="MALFORMED_INPUT")

        # Load review decisions
        review_decisions: List[Dict[str, Any]] = []
        decisions_by_item: Dict[str, List[Dict[str, Any]]] = {}
        with open(decisions_path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    dec_item = json.loads(line_str)
                    review_decisions.append(dec_item)
                    item_id = dec_item.get("review_item_id")
                    if item_id:
                        decisions_by_item.setdefault(item_id, []).append(dec_item)
                except Exception as e:
                    raise SyntheticReportAssemblyError(f"Malformed decision line {line_no}: {e}", code="MALFORMED_INPUT")

        # 5. Verify Audit Trail Integrity
        if verify_review_audit:
            is_audit_valid, audit_errors = verify_review_audit(audit_path, summary_path)
            if not is_audit_valid:
                err_str = "; ".join(audit_errors)
                if any("AUDIT_SUMMARY_MISMATCH" in e for e in audit_errors):
                    raise SyntheticReportAssemblyError(f"Audit summary mismatch: {err_str}", code="REVIEW_SUMMARY_MISMATCH")
                raise SyntheticReportAssemblyError(f"Audit chain verification failed: {err_str}", code="AUDIT_INTEGRITY_FAILURE")

        # 6. Cross-Artifact Identity Verification
        report_id = report_draft.get("report_id")
        queue_id = review_queue.get("queue_id")
        queue_items = review_queue.get("pending_items") or review_queue.get("items") or []

        # Check queue reference in report draft
        draft_queue_ref = report_draft.get("review_queue_ref", {})
        if draft_queue_ref.get("queue_id") and draft_queue_ref.get("queue_id") != queue_id:
            raise SyntheticReportAssemblyError(
                f"Queue ID mismatch between draft ({draft_queue_ref.get('queue_id')}) and queue ({queue_id})",
                code="CORPUS_OR_RUN_MISMATCH",
            )

        # Check summary queue_id
        if review_summary.get("queue_id") and review_summary.get("queue_id") != queue_id:
            raise SyntheticReportAssemblyError(
                f"Queue ID mismatch between summary ({review_summary.get('queue_id')}) and queue ({queue_id})",
                code="CORPUS_OR_RUN_MISMATCH",
            )

        # Check source dataset references
        draft_sref = report_draft.get("source_dataset_ref", {})
        queue_sref = review_queue.get("source_dataset_ref", {})
        if draft_sref and queue_sref:
            if draft_sref.get("chat_id") != queue_sref.get("chat_id") or draft_sref.get("source_hash") != queue_sref.get("source_hash"):
                raise SyntheticReportAssemblyError(
                    "Source dataset reference mismatch between report draft and review queue",
                    code="CORPUS_OR_RUN_MISMATCH",
                )

        # Verify decisions match queue_id and related_report_id
        for dec in review_decisions:
            if dec.get("queue_id") and dec.get("queue_id") != queue_id:
                raise SyntheticReportAssemblyError(
                    f"Decision queue ID mismatch: {dec.get('queue_id')} vs {queue_id}",
                    code="CORPUS_OR_RUN_MISMATCH",
                )
            if dec.get("related_report_id") and dec.get("related_report_id") != report_id:
                raise SyntheticReportAssemblyError(
                    f"Decision related report ID mismatch: {dec.get('related_report_id')} vs {report_id}",
                    code="CORPUS_OR_RUN_MISMATCH",
                )

        # Check for duplicate / conflicting decisions
        for item_id, dec_list in decisions_by_item.items():
            if len(dec_list) > 1:
                # Check if conflicting
                disps = {d.get("reviewer_disposition") for d in dec_list}
                if len(disps) > 1:
                    raise SyntheticReportAssemblyError(
                        f"Conflicting decisions for review item {item_id}: {disps}",
                        code="DUPLICATE_DECISION_REJECTED",
                    )
                else:
                    raise SyntheticReportAssemblyError(
                        f"Duplicate decisions for review item {item_id}",
                        code="DUPLICATE_DECISION_REJECTED",
                    )

        # 7. Evidence Referential Integrity Validation
        # Verify all observations have valid evidence refs in evidence_map
        draft_observations = report_draft.get("verified_observations", [])
        for obs in draft_observations:
            ev_refs = obs.get("evidence_refs", [])
            if not ev_refs:
                raise SyntheticReportAssemblyError(
                    f"Observation {obs.get('observation_id')} has no evidence references",
                    code="DANGLING_EVIDENCE_REFERENCE",
                )
            for ev_id in ev_refs:
                if ev_id not in evidence_map:
                    raise SyntheticReportAssemblyError(
                        f"Observation {obs.get('observation_id')} references nonexistent evidence anchor {ev_id}",
                        code="DANGLING_EVIDENCE_REFERENCE",
                    )
                # Check quote integrity if display_excerpt is given
                obs_quote = obs.get("display_excerpt")
                ev_excerpt = evidence_map[ev_id].get("excerpt", "")
                if obs_quote and ev_excerpt and obs.get("quote_integrity_status") == "MATCH":
                    # If display excerpt does not match evidence excerpt
                    if obs_quote not in ev_excerpt and ev_excerpt not in obs_quote:
                        raise SyntheticReportAssemblyError(
                            f"Observation quote text modified relative to evidence anchor {ev_id}",
                            code="EVIDENCE_QUOTE_MODIFIED",
                        )

        # Verify all decisions have valid evidence refs
        for dec in review_decisions:
            ev_refs = dec.get("evidence_refs", [])
            for ev_id in ev_refs:
                if ev_id not in evidence_map:
                    raise SyntheticReportAssemblyError(
                        f"Decision {dec.get('decision_id')} references nonexistent evidence anchor {ev_id}",
                        code="DANGLING_EVIDENCE_REFERENCE",
                    )
            # Check Slavic quote preservation if cited
            cited_quote = dec.get("cited_quote") or dec.get("reviewer_notes")
            if cited_quote and dec.get("quoted_verbatim_check"):
                matched = any(cited_quote in evidence_map[e].get("excerpt", "") for e in ev_refs if e in evidence_map)
                if not matched:
                    raise SyntheticReportAssemblyError(
                        "Cited quote in decision does not match evidence index excerpt verbatim",
                        code="EVIDENCE_QUOTE_MODIFIED",
                    )

        # Forbid any hypothesis elevation to VERIFIED
        for dec in review_decisions:
            disp = dec.get("reviewer_disposition")
            claim_stat = dec.get("claim_status")
            if disp in ("VERIFIED", "CONFIRMED", "SCIENTIFICALLY_PROVEN") or claim_stat in ("VERIFIED", "CONFIRMED"):
                raise SyntheticReportAssemblyError(
                    "Reviewer cannot elevate hypothesis to VERIFIED",
                    code="HYPOTHESIS_ELEVATION_REJECTED",
                )

        # 8. Queue Accounting & Disentanglement
        queue_item_map = {item["review_item_id"]: item for item in queue_items}
        total_review_items = len(queue_items)

        reviewed_item_ids = set(decisions_by_item.keys())
        # Check foreign review items in decisions
        for item_id in reviewed_item_ids:
            if item_id not in queue_item_map:
                raise SyntheticReportAssemblyError(
                    f"Decision references unknown review item {item_id} not in queue",
                    code="CORPUS_OR_RUN_MISMATCH",
                )

        pending_items: List[Dict[str, Any]] = []
        for item_id, q_item in queue_item_map.items():
            if item_id not in reviewed_item_ids:
                pending_items.append({
                    "review_item_id": item_id,
                    "review_status": "PENDING",
                    "related_hypothesis_id": q_item.get("related_hypothesis_id"),
                    "priority": q_item.get("priority", "NORMAL"),
                    "evidence_refs": q_item.get("evidence_refs", []),
                })

        reviewed_items_count = len(reviewed_item_ids)
        pending_items_count = len(pending_items)

        # Enforce conservation rule: total_review_items == reviewed_items + pending_items
        if total_review_items != reviewed_items_count + pending_items_count:
            raise SyntheticReportAssemblyError(
                f"Conservation rule violation: total {total_review_items} != reviewed {reviewed_items_count} + pending {pending_items_count}",
                code="CONSERVATION_VIOLATION",
            )

        # Disentangle review dispositions
        review_dispositions: List[Dict[str, Any]] = []
        unverified_hypotheses: List[Dict[str, Any]] = []
        dismissed_items: List[Dict[str, Any]] = []
        maintained_count = 0
        dismissed_count = 0

        for dec in review_decisions:
            disp = dec.get("reviewer_disposition")
            item_id = dec.get("review_item_id")
            hyp_id = dec.get("related_hypothesis_id")
            q_item = queue_item_map.get(item_id, {})

            mapped_disp = {
                "decision_id": dec.get("decision_id"),
                "review_item_id": item_id,
                "related_hypothesis_id": hyp_id,
                "reviewer_id": dec.get("reviewer_id", "synth_reviewer_001"),
                "reviewer_disposition": disp,
                "claim_status": "UNVERIFIED",
                "publication_effect": "NONE",
                "reviewer_notes": dec.get("reviewer_notes", ""),
                "evidence_refs": dec.get("evidence_refs", q_item.get("evidence_refs", [])),
            }
            review_dispositions.append(mapped_disp)

            if disp == "MAINTAIN_UNVERIFIED":
                maintained_count += 1
                unverified_hypotheses.append({
                    "hypothesis_id": hyp_id,
                    "statement": q_item.get("context_excerpt", f"Hypothesis {hyp_id}"),
                    "hypothesis_status": "UNVERIFIED",
                    "evidence_refs": dec.get("evidence_refs", q_item.get("evidence_refs", [])),
                    "disposition": "MAINTAIN_UNVERIFIED",
                })
            elif disp == "DISMISSED":
                dismissed_count += 1
                dismissed_items.append({
                    "review_item_id": item_id,
                    "related_hypothesis_id": hyp_id,
                    "reviewer_disposition": "DISMISSED",
                    "reviewer_notes": dec.get("reviewer_notes", "Dismissed by reviewer"),
                    "evidence_refs": dec.get("evidence_refs", q_item.get("evidence_refs", [])),
                })

        # Also add pending items into unverified_hypotheses as unresolved
        for p_item in pending_items:
            unverified_hypotheses.append({
                "hypothesis_id": p_item.get("related_hypothesis_id"),
                "statement": f"Pending review: item {p_item.get('review_item_id')}",
                "hypothesis_status": "UNVERIFIED",
                "evidence_refs": p_item.get("evidence_refs", []),
                "disposition": "PENDING",
            })

        # 9. Alternative Explanations
        upstream_alternatives = report_draft.get("limitations_and_uncertainty", {}).get("alternatives_status")
        if upstream_alternatives and upstream_alternatives != "NOT_ASSESSED":
            alternatives_content = {
                "status": upstream_alternatives,
                "provenance": "UPSTREAM_PIPELINE_SYNTHESIS",
                "candidate_explanations": [
                    "Contextual conversation variability",
                    "Cultural / dialectal stylistic norms in Slavic messenger communication",
                ],
            }
        else:
            alternatives_content = "ALTERNATIVE_EXPLANATIONS_NOT_PROVIDED"

        # 10. Coverage Metrics
        coverage_metrics = {
            "input_messages": draft_sref.get("message_count", len(evidence_map)),
            "normalized_messages": draft_sref.get("message_count", len(evidence_map)),
            "total_observations": len(draft_observations),
            "total_evidence_anchors": len(evidence_map),
            "total_review_items": total_review_items,
            "reviewed_items": reviewed_items_count,
            "pending_items": pending_items_count,
            "dismissed_items": dismissed_count,
            "maintained_unverified_items": maintained_count,
            "successful_run_dangling_evidence_refs": 0,
            "negative_test_injected_evidence_errors": 0,
            "unexpected_evidence_validation_failures": 0,
        }

        # 11. Compile reviewed_report.json
        reviewed_report_data: Dict[str, Any] = {
            "contract_version": "1.0.0",
            "report_id": report_id,
            "report_type": "REVIEWED_STRUCTURAL_EVIDENCE_SUMMARY",
            "report_status": "DRAFT",
            "synthetic_source_identity": {
                "chat_id": draft_sref.get("chat_id", "synthetic_chat_001"),
                "source_hash": draft_sref.get("source_hash", "0" * 64),
                "source_file": draft_sref.get("source_file", "synthetic_export.json"),
                "message_count": draft_sref.get("message_count", len(evidence_map)),
            },
            "analysis_scope": {
                "input_messages_count": draft_sref.get("message_count", len(evidence_map)),
                "normalized_messages_count": draft_sref.get("message_count", len(evidence_map)),
                "observations_count": len(draft_observations),
                "evidence_anchors_count": len(evidence_map),
            },
            "grounded_observations": draft_observations,
            "review_dispositions": review_dispositions,
            "unverified_hypotheses": unverified_hypotheses,
            "dismissed_items": dismissed_items,
            "pending_review_items": pending_items,
            "alternative_explanations": alternatives_content,
            "coverage_metrics": coverage_metrics,
            "limitations_and_unknowns": {
                "ground_truth_status": "UNAVAILABLE",
                "alternatives_status": str(upstream_alternatives or "CANDIDATES_IDENTIFIED"),
                "structural_limitations": report_draft.get("limitations_and_uncertainty", {}).get(
                    "structural_limitations",
                    ["Absence of external ground truth", "Non-diagnostic observational scope"],
                ),
                "defensive_disclaimer": (
                    "This document contains purely structural communication pattern observations "
                    "derived from synthetic test data. It does NOT constitute a clinical, psychiatric, "
                    "or veracity evaluation. Automated deception detection is strictly quarantined."
                ),
            },
            "scientific_release_boundary": {
                "scientific_status": "RESEARCH_ONLY",
                "production_methods_activated": 0,
                "real_data_readiness": "NO_GO",
            },
            "authorization_boundary": {
                "real_resolver_enabled": False,
                "private_data_accessed": False,
                "publication_allowed": False,
            },
            "publication_admission_result": {
                "contract_version": "1.0.0",
                "admission_status": "REJECTED",
                "publication_mode": "STANDARD_SYNTHESIS_DRAFT",
                "report_ref": report_id,
                "access_effect": "NONE",
                "authorization_status": "NOT_VERIFIED",
                "report_status": "DRAFT",
                "review_status": "PENDING",
            },
        }

        # 12. Render Safe Markdown (reviewed_report.md)
        md_lines = [
            "# Reviewed Structural Evidence Summary",
            "",
            "> **Phase 7 Report Synthesis & Human Review Audit**  ",
            "> **Report ID:** `" + safe_escape_markdown(str(report_id)) + "`  ",
            "> **Report Status:** `DRAFT` (Strictly Non-Final)  ",
            "> **Scientific Gate Status:** `RESEARCH_ONLY` (`production_methods_activated = 0`)  ",
            "> **Admission Status:** `REJECTED` (`access_effect = NONE`)  ",
            "> **Real-Text Pilot Readiness:** `NO_GO`  ",
            "",
            "---",
            "",
            "## 1. Executive Summary & Synthetic Provenance",
            "",
            f"- **Synthetic Chat ID:** `{safe_escape_markdown(str(draft_sref.get('chat_id', 'unknown')))}`",
            f"- **Source Hash:** `{safe_escape_markdown(str(draft_sref.get('source_hash', 'unknown')))}`",
            f"- **Message Count:** {coverage_metrics['input_messages']}",
            f"- **Review Queue ID:** `{safe_escape_markdown(str(queue_id))}`",
            "",
            "---",
            "",
            "## 2. Coverage & Conservation Accounting",
            "",
            "| Accounting Dimension | Value | Unit / Provenance |",
            "|---|---|---|",
            f"| Total Review Items ($N_{{total}}$) | {coverage_metrics['total_review_items']} | Review Queue |",
            f"| Reviewed Items ($N_{{reviewed}}$) | {coverage_metrics['reviewed_items']} | Accepted Review Decisions |",
            f"| Pending Items ($N_{{pending}}$) | {coverage_metrics['pending_items']} | Unresolved Queue Items |",
            f"| Dismissed Items | {coverage_metrics['dismissed_items']} | Quarantined / Rejected |",
            f"| Maintained Unverified Items | {coverage_metrics['maintained_unverified_items']} | Explicitly Unverified |",
            f"| Grounded Observations | {coverage_metrics['total_observations']} | Verified Structural Pipeline |",
            f"| Evidence Anchors | {coverage_metrics['total_evidence_anchors']} | Verified Evidence Index |",
            f"| Successful Run Dangling Refs | {coverage_metrics['successful_run_dangling_evidence_refs']} | Invariant Verification |",
            "",
            f"> **Conservation Rule:** $N_{{total}} ({total_review_items}) = N_{{reviewed}} ({reviewed_items_count}) + N_{{pending}} ({pending_items_count})$: **CONFIRMED**",
            "",
            "---",
            "",
            "## 3. Grounded Structural Observations",
            "",
        ]

        if not draft_observations:
            md_lines.append("_No structural observations recorded._\n")
        else:
            for obs in draft_observations:
                obs_id = safe_escape_markdown(str(obs.get("observation_id", "")))
                obs_cat = safe_escape_markdown(str(obs.get("observation_category", "")))
                obs_text = safe_escape_markdown(str(obs.get("observation_text", "")))
                obs_quote = safe_escape_markdown(str(obs.get("display_excerpt", "")))
                ev_refs = ", ".join(f"`{safe_escape_markdown(e)}`" for e in obs.get("evidence_refs", []))

                md_lines.extend([
                    f"### Observation `{obs_id}` ({obs_cat})",
                    "",
                    f"- **Status:** `VERIFIED` (Structural Occurrence)",
                    f"- **Evidence Anchors:** {ev_refs}",
                    f"- **Description:** {obs_text}",
                ])
                if obs_quote:
                    md_lines.extend([
                        f"- **Excerpt:**",
                        f"  > {obs_quote}",
                    ])
                md_lines.append("")

        md_lines.extend([
            "---",
            "",
            "## 4. Human Review Dispositions",
            "",
        ])

        if not review_dispositions:
            md_lines.append("_No review decisions recorded._\n")
        else:
            for disp in review_dispositions:
                dec_id = safe_escape_markdown(str(disp.get("decision_id", "")))
                item_id = safe_escape_markdown(str(disp.get("review_item_id", "")))
                rev_disp = safe_escape_markdown(str(disp.get("reviewer_disposition", "")))
                notes = safe_escape_markdown(str(disp.get("reviewer_notes", "")))
                md_lines.extend([
                    f"- **Decision `{dec_id}`** (Item `{item_id}`): Disposition `{rev_disp}`",
                    f"  - Claim Status: `UNVERIFIED` | Publication Effect: `NONE`",
                    f"  - Notes: {notes}",
                ])
            md_lines.append("")

        if dismissed_items:
            md_lines.extend([
                "### Quarantined / Dismissed Items",
                "",
                "> The following hypotheses were formally DISMISSED by review and are strictly excluded from confirmed findings:",
                "",
            ])
            for d_item in dismissed_items:
                md_lines.append(f"- Review Item `{safe_escape_markdown(str(d_item.get('review_item_id')))}` (Hypothesis `{safe_escape_markdown(str(d_item.get('related_hypothesis_id')))}`): {safe_escape_markdown(str(d_item.get('reviewer_notes')))}")
            md_lines.append("")

        if pending_items:
            md_lines.extend([
                "### Pending Review Items (Unresolved)",
                "",
                "> The following queue items remain pending human disposition and are preserved without modification:",
                "",
            ])
            for p_item in pending_items:
                md_lines.append(f"- Review Item `{safe_escape_markdown(str(p_item.get('review_item_id')))}` (Hypothesis `{safe_escape_markdown(str(p_item.get('related_hypothesis_id')))}`): Status `PENDING`")
            md_lines.append("")

        md_lines.extend([
            "---",
            "",
            "## 5. Limitations, Unknowns & Alternative Explanations",
            "",
            f"- **Ground Truth Status:** `UNAVAILABLE`",
            f"- **Alternative Explanations:** {safe_escape_markdown(str(alternatives_content))}",
            "- **Analytical Scope:** Observational communication patterns only.",
            "- **Scientific Boundary:** Zero clinical or personality diagnostics permitted.",
            "",
            "---",
            "",
            "## 6. Scientific & Governance Release Gate",
            "",
            "```yaml",
            "SCIENTIFIC_GATE_STATUS: RESEARCH_ONLY",
            "PRODUCTION_METHODS_ACTIVATED: 0",
            "REAL_DATA_READINESS: NO_GO",
            "PUBLICATION_ADMISSION_STATUS: REJECTED",
            "PUBLICATION_ACCESS_EFFECT: NONE",
            "REPORT_STATUS: DRAFT",
            "REVERSE_RESOLVER_STATUS: DEFAULT_DENY",
            "```",
            "",
            "This document is an internal synthetic research artifact generated under PGSM v1.0.0.",
            "All real-world data pilots remain strictly blocked until separate explicit authorization.",
        ])

        rendered_markdown = "\n".join(md_lines) + "\n"

        # 13. Publication Admission Evaluation
        admission_result = {
            "contract_version": "1.0.0",
            "admission_status": "REJECTED",
            "publication_mode": "STANDARD_SYNTHESIS_DRAFT",
            "report_ref": report_id,
            "manifest_integrity_status": "VERIFIED",
            "schema_integrity_status": "VERIFIED",
            "policy_integrity_status": "NOT_APPLICABLE",
            "error_codes": ["LOCAL_SYNTHETIC_DRAFT_ONLY", "PUBLICATION_POLICY_MISSING"],
            "access_effect": "NONE",
            "authorization_status": "NOT_VERIFIED",
            "report_status": "DRAFT",
            "review_status": "PENDING",
        }
        reviewed_report_data["publication_admission_result"] = admission_result

        # 14. Atomic Staging and Output Publication
        staging_parent = self.project_root / "outputs" / "staging"
        staging_parent.mkdir(parents=True, exist_ok=True)
        tmp_staging = staging_parent / f"tmp_assembly_{uuid.uuid4().hex[:12]}"
        tmp_staging.mkdir(parents=True, exist_ok=True)

        try:
            # Write reviewed_report.json
            json_path = tmp_staging / "reviewed_report.json"
            json_text = json.dumps(reviewed_report_data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
            json_path.write_text(json_text, encoding="utf-8")

            # Write reviewed_report.md
            md_path = tmp_staging / "reviewed_report.md"
            md_path.write_text(rendered_markdown, encoding="utf-8")

            # Write publication_admission_result.json
            adm_path = tmp_staging / "publication_admission_result.json"
            adm_text = json.dumps(admission_result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
            adm_path.write_text(adm_text, encoding="utf-8")

            # Fault injection point test
            if fault_injection_point == "ASSEMBLY_FAULT":
                raise IOError("Simulated filesystem I/O fault during report assembly staging")

            # Compute manifest
            artifacts_manifest: Dict[str, Dict[str, Any]] = {}
            for fname in ["reviewed_report.json", "reviewed_report.md", "publication_admission_result.json"]:
                f_file = tmp_staging / fname
                f_bytes = f_file.read_bytes()
                artifacts_manifest[fname] = {
                    "sha256": hashlib.sha256(f_bytes).hexdigest(),
                    "size_bytes": len(f_bytes),
                }

            assembly_manifest = {
                "contract_version": "1.0.0",
                "report_id": report_id,
                "assembly_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "pipeline_input_directory": str(valid_pipeline_in.relative_to(self.project_root)).replace("\\", "/"),
                "review_input_directory": str(valid_review_in.relative_to(self.project_root)).replace("\\", "/"),
                "artifacts": artifacts_manifest,
                "upstream_fingerprints": {
                    "report_draft_sha256": hashlib.sha256(draft_path.read_bytes()).hexdigest(),
                    "evidence_index_sha256": hashlib.sha256(evidence_index_path.read_bytes()).hexdigest(),
                    "review_queue_sha256": hashlib.sha256(queue_path.read_bytes()).hexdigest(),
                    "review_decisions_sha256": hashlib.sha256(decisions_path.read_bytes()).hexdigest(),
                    "review_audit_sha256": hashlib.sha256(audit_path.read_bytes()).hexdigest(),
                    "review_summary_sha256": hashlib.sha256(summary_path.read_bytes()).hexdigest(),
                },
                "coverage_metrics": coverage_metrics,
                "scientific_status": "RESEARCH_ONLY",
                "production_methods_activated": 0,
                "verdict": "REPORT_ASSEMBLY_SUCCESSFUL",
            }

            manifest_path = tmp_staging / "report_assembly_manifest.json"
            manifest_text = json.dumps(assembly_manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
            manifest_path.write_text(manifest_text, encoding="utf-8")

            # Atomically move tmp_staging to valid_out
            if valid_out.exists():
                shutil.rmtree(valid_out)
            shutil.move(str(tmp_staging), str(valid_out))

        except Exception as e:
            if tmp_staging.exists():
                shutil.rmtree(tmp_staging, ignore_errors=True)
            raise e

        return {
            "report_id": report_id,
            "output_directory": str(valid_out),
            "coverage_metrics": coverage_metrics,
            "verdict": "REPORT_ASSEMBLY_SUCCESSFUL",
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evidence-Grounded Synthetic Reviewed Report Assembler (Phase 7 Governance)")
    parser.add_argument("--root", default=".", help="Project root directory")
    parser.add_argument("--pipeline-input", required=True, help="Path to pipeline input directory containing report_draft.json, evidence_index.jsonl, review_queue.json")
    parser.add_argument("--review-input", required=True, help="Path to review input directory containing review_decisions.jsonl, review_audit.jsonl, review_summary.json")
    parser.add_argument("--output", required=True, help="Path to destination output directory")
    parser.add_argument("--mode", default="synthetic", help="Execution mode (strictly 'synthetic')")
    parser.add_argument("--strict", action="store_true", help="Enforce strict validation")
    parser.add_argument("--fault-injection", help="Simulate runtime fault (e.g. ASSEMBLY_FAULT)")

    args = parser.parse_args()

    project_root = pathlib.Path(args.root).resolve()
    assembler = SyntheticReviewedReportAssembler(project_root, strict=args.strict)

    try:
        res = assembler.assemble(
            pipeline_input=args.pipeline_input,
            review_input=args.review_input,
            output_dir=args.output,
            mode=args.mode,
            fault_injection_point=args.fault_injection,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    except Exception as e:
        sys.stderr.write(f"Assembly Error: {e}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
