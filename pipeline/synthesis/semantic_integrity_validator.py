# -*- coding: utf-8 -*-
"""Semantic Integrity Validator (Phase 7 Synthesis & Human Review Governance).

Deterministic, fail-closed validator that enforces typed entity ontology,
population-level conservation, item-level review queue parity, exclusion integrity,
and scientific evidence traceability across the PsychoPassport Human Review Universe.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


class SemanticIntegrityValidator:
    """Deterministic, fail-closed validator for Typed Review Universe semantic integrity."""

    CONTRACT_VERSION = "1.0.0"

    ALLOWED_ENTITY_TYPES = {
        "SOURCE_FILE",
        "MESSAGE",
        "CANDIDATE",
        "CLAIM",
        "LITERATURE_WORK",
        "LITERATURE_REFERENCE",
        "METHODOLOGY_MENTION",
        "REVIEW_ITEM",
        "REVIEW_DECISION",
        "DOCUMENT_ATTACHMENT",
    }

    ALLOWED_MIGRATION_STATUSES = {
        "IDENTITY_PRESERVED",
        "VALID_RECLASSIFICATION",
        "TYPE_CONVERSION_WITH_EVIDENCE",
        "CROSS_POPULATION_RELATIONSHIP",
        "DUPLICATE_ALIAS",
    }

    FORBIDDEN_MIGRATION_STATUSES = {
        "SOURCE_MISMATCH",
        "UNJUSTIFIED_RECLASSIFICATION",
        "UNMATCHED",
    }

    def __init__(self, project_root: Optional[Path] = None) -> None:
        if project_root is None:
            self.project_root = Path(__file__).resolve().parent.parent.parent
        else:
            self.project_root = Path(project_root).resolve()

    def validate_typed_identities(self, records: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
        """Verify typed identity uniqueness and namespace integrity."""
        errors: List[str] = []
        seen_canonical_ids: Set[str] = set()

        for idx, r in enumerate(records):
            entity_type = r.get("entity_type")
            canonical_id = r.get("canonical_id")

            if not entity_type or entity_type not in self.ALLOWED_ENTITY_TYPES:
                errors.append(f"Row {idx+1}: Invalid or missing entity_type: '{entity_type}'")
                continue

            if not canonical_id:
                errors.append(f"Row {idx+1}: Missing canonical_id for entity_type '{entity_type}'")
                continue

            # Verify namespace prefix
            if ":" not in canonical_id:
                errors.append(f"Row {idx+1}: canonical_id '{canonical_id}' lacks namespace prefix")

            if canonical_id in seen_canonical_ids:
                errors.append(f"POPULATION_ID_COLLISION: Duplicate canonical_id '{canonical_id}' at row {idx+1}")
            else:
                seen_canonical_ids.add(canonical_id)

        return (len(errors) == 0, errors)

    def validate_category_migration(self, records: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
        """Verify category migration legitimacy and prevent unjustified replacements."""
        errors: List[str] = []

        for idx, r in enumerate(records):
            status = r.get("migration_status")
            if status in self.FORBIDDEN_MIGRATION_STATUSES or not status:
                errors.append(
                    f"UNJUSTIFIED_POPULATION_REPLACEMENT: Row {idx+1} ({r.get('canonical_id')}): "
                    f"Forbidden or missing migration_status: '{status}'"
                )
            elif status not in self.ALLOWED_MIGRATION_STATUSES:
                errors.append(f"Row {idx+1}: Unknown migration_status '{status}'")

            # Check for missing justification
            if not r.get("change_justification"):
                errors.append(f"Row {idx+1}: Missing change_justification for '{r.get('canonical_id')}'")

        return (len(errors) == 0, errors)

    def validate_queue_semantic_parity(self, parity_data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Verify 1:1 attribute and identity parity between review queue and package."""
        errors: List[str] = []

        discrepancy = parity_data.get("discrepancy_count", -1)
        if discrepancy != 0:
            errors.append(f"PACKAGE_PARITY_FAILED: Discrepancy count is {discrepancy} (expected 0)")

        dim_results = parity_data.get("attribute_audit_dimensions", {})
        for dim, passed in dim_results.items():
            if not passed:
                if "category" in dim:
                    errors.append(f"CATEGORY_PARITY_FAILED: Attribute dimension '{dim}' failed")
                else:
                    errors.append(f"ATTRIBUTE_PARITY_FAILED: Attribute dimension '{dim}' failed")

        total_q = parity_data.get("total_queue_items", 0)
        total_p = parity_data.get("total_package_items", 0)
        if total_q != total_p or total_q != 3028:
            errors.append(f"QUEUE_COUNT_MISMATCH: Queue={total_q}, Package={total_p} (expected 3028)")

        return (len(errors) == 0, errors)

    def validate_exclusion_integrity(self, records: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
        """Verify that all exclusions are accounted for with explicit reason codes and provenance."""
        errors: List[str] = []

        if len(records) != 425:
            errors.append(f"EXCLUSION_COUNT_MISMATCH: Found {len(records)} exclusions (expected exactly 425)")

        doc_count = 0
        mth_count = 0

        for idx, r in enumerate(records):
            etype = r.get("entity_type")
            reason = r.get("reason_code")
            owner_reg = r.get("alternate_owner_registry")

            if not reason:
                errors.append(f"EXCLUSION_REASON_MISSING: Row {idx+1} ({r.get('canonical_id')}) lacks reason_code")

            if not owner_reg:
                errors.append(f"EXCLUSION_PROVENANCE_MISSING: Row {idx+1} lacks alternate_owner_registry")

            if etype == "DOCUMENT_ATTACHMENT":
                doc_count += 1
            elif etype == "METHODOLOGY_MENTION":
                mth_count += 1
            else:
                errors.append(f"Row {idx+1}: Unexpected exclusion entity_type '{etype}'")

        if doc_count != 266:
            errors.append(f"DOC_ATTACHMENT_MISMATCH: Found {doc_count} document attachments (expected 266)")
        if mth_count != 159:
            errors.append(f"NEUTRAL_MENTION_MISMATCH: Found {mth_count} neutral mentions (expected 159)")

        return (len(errors) == 0, errors)

    def validate_scientific_claims_semantics(
        self,
        claims: List[Dict[str, Any]],
        total_works_count: int = 93,
    ) -> Tuple[bool, List[str]]:
        """Verify distinct claim vs work denominators and reject unverified promotion."""
        errors: List[str] = []

        claims_count = len(claims)
        if claims_count == total_works_count:
            errors.append(
                f"SCIENTIFIC_DENOMINATOR_INVALID: Claims count ({claims_count}) conflated with "
                f"works count ({total_works_count})"
            )

        for idx, c in enumerate(claims):
            # Check for candidate conflation
            cid = c.get("claim_id", "")
            if cid.startswith("cand:") or c.get("entity_type") == "CANDIDATE":
                errors.append(
                    f"POPULATION_TYPE_CONFLATION: Candidate observation '{cid}' conflated with scientific claim/work"
                )

            # Check for premature verification promotion
            status = c.get("verification_status") or c.get("evidence_status")
            if status in ("VERIFIED", "PRODUCTION_APPROVED", "SCIENTIFICALLY_VERIFIED"):
                errors.append(
                    f"SCIENTIFIC_GATE_REJECTED: Claim '{cid}' promoted to '{status}' without full-text proof"
                )

            # Check that citation has work_id
            if c.get("matched_citation") and not c.get("work_id"):
                errors.append(f"WORK_REFERENCE_MISSING: Claim '{cid}' has citation but lacks work_id")

        return (len(errors) == 0, errors)

    def validate_source_locator_privacy(self, records: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
        """Audit source locators for direct identity disclosure or PII."""
        errors: List[str] = []

        phone_regex = re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")
        email_regex = re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:com|org|net|edu|gov|io|ru|ua|me|info|biz)\b",
            re.IGNORECASE,
        )

        for idx, r in enumerate(records):
            locator = str(r.get("source_locator") or "")

            if phone_regex.search(locator) or email_regex.search(locator):
                errors.append(
                    f"REFERENCE_PRIVACY_REVIEW_REQUIRED: PII detected in locator at row {idx+1}: '{locator}'"
                )

        return (len(errors) == 0, errors)

    def validate_provenance_graph(self, records: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
        """Audit provenance graph edges for duplicate relationships and invalid endpoints."""
        errors: List[str] = []
        seen_edges: Set[Tuple[str, str, str]] = set()
        has_mentions = False

        for idx, r in enumerate(records):
            s = str(r.get("source_entity") or "")
            t = str(r.get("target_entity") or "")
            rel = str(r.get("relationship_type") or "")

            if rel in ("MENTIONS_METHODOLOGY", "METHODOLOGY_MENTION"):
                has_mentions = True

            edge_key = (s, rel, t)
            if edge_key in seen_edges:
                errors.append(f"RELATIONSHIP_DUPLICATE: Duplicate edge ({s} -> {rel} -> {t}) at row {idx+1}")
            else:
                seen_edges.add(edge_key)

            if rel == "EXTRACTED_CLAIM" and s == "msg:filatov_alex":
                errors.append(f"INVALID_ENDPOINT: Row {idx+1} source is directory 'msg:filatov_alex', not granular message")
            elif rel == "CONTAINS_ATTACHMENT" and s == "msg:inputs":
                errors.append(f"INVALID_ENDPOINT: Row {idx+1} source is root folder 'msg:inputs', not granular message")

        if records and not has_mentions:
            errors.append("GRAPH_OMISSION: Missing methodology mention edges in provenance graph")

        return (len(errors) == 0, errors)

    def validate_quarantine_context(self, records: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
        """Audit quarantine records to ensure academic critiques are not placed in active quarantine."""
        errors: List[str] = []
        for idx, r in enumerate(records):
            category = r.get("category")
            disposition = r.get("current_disposition") or r.get("disposition")
            is_critique = r.get("is_academic_critique") or category == "ACADEMIC_CRITIQUE"

            if is_critique and disposition == "CONFIRMED_QUARANTINE":
                errors.append(
                    f"QUARANTINE_CONTEXT_ERROR: Academic critique '{r.get('canonical_id')}' mistakenly placed in active quarantine"
                )
        return (len(errors) == 0, errors)

    def validate_source_references(self, records: List[Dict[str, Any]], valid_sources: Set[str]) -> Tuple[bool, List[str]]:
        """Verify that source locators resolve against verified source register."""
        errors: List[str] = []
        for idx, r in enumerate(records):
            locator = str(r.get("source_locator") or "")
            if locator and locator not in valid_sources and locator.split(":")[-1] not in valid_sources:
                errors.append(f"SOURCE_REFERENCE_UNRESOLVED: Locator '{locator}' at row {idx+1} does not resolve to known source")
        return (len(errors) == 0, errors)

    def validate_phase_exit_preconditions(
        self,
        tech_ready: bool,
        evidence_verified: bool,
        reviewer_done: bool,
    ) -> Tuple[bool, List[str]]:
        """Enforce strict gate prerequisites before allowing PH-07 phase exit."""
        errors: List[str] = []
        if not tech_ready:
            errors.append("PHASE_EXIT_REJECTED: Technical pipeline and review queue not ready")
        if not evidence_verified:
            errors.append("PHASE_EXIT_REJECTED: Scientific evidence verification is incomplete (0/216 claims verified)")
        if not reviewer_done:
            errors.append("PHASE_EXIT_REJECTED: Human reviewer sessions and authorization tokens are pending")
        return (len(errors) == 0, errors)

    def validate_entity_types(self, records: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
        """Verify that document files are not misclassified as text messages without relationship."""
        errors: List[str] = []
        for idx, r in enumerate(records):
            path = str(r.get("source_path") or r.get("filename") or "")
            declared = r.get("entity_type")
            if (path.endswith(".pdf") or path.endswith(".docx")) and declared == "MESSAGE":
                errors.append(f"ENTITY_TYPE_MISMATCH: Document file '{path}' misclassified as MESSAGE at row {idx+1}")
        return (len(errors) == 0, errors)

    def validate_full_gate(self, task_dir: Path) -> Dict[str, Any]:
        """Execute full semantic integrity audit across all task deliverables."""
        task_dir = Path(task_dir)
        reconstruction_file = task_dir / "POPULATION_RECONSTRUCTION.jsonl"
        migration_file = task_dir / "REVIEW_CATEGORY_MIGRATION_CROSSWALK.jsonl"
        parity_file = task_dir / "REVIEW_QUEUE_SEMANTIC_PARITY.json"
        exclusion_file = task_dir / "EXCLUSION_SEMANTIC_INTEGRITY.jsonl"

        all_errors: List[str] = []
        checks_passed: Dict[str, bool] = {}

        # 1. Typed Identities
        if not reconstruction_file.exists():
            reconstruction_file = self.project_root / "project_state/tasks/TZ-0046-typed-review-universe-semantic-reconciliation/POPULATION_RECONSTRUCTION.jsonl"
        if reconstruction_file.exists():
            with open(reconstruction_file, "r", encoding="utf-8") as f:
                reconstruction_records = [json.loads(line) for line in f]
            ok_id, err_id = self.validate_typed_identities(reconstruction_records)
            checks_passed["typed_identities"] = ok_id
            all_errors.extend(err_id)
        else:
            checks_passed["typed_identities"] = False
            all_errors.append("POPULATION_RECONSTRUCTION.jsonl missing")

        # 2. Category Migration
        if not migration_file.exists():
            migration_file = self.project_root / "project_state/tasks/TZ-0046-typed-review-universe-semantic-reconciliation/REVIEW_CATEGORY_MIGRATION_CROSSWALK.jsonl"
        if migration_file.exists():
            with open(migration_file, "r", encoding="utf-8") as f:
                migration_records = [json.loads(line) for line in f]
            ok_mig, err_mig = self.validate_category_migration(migration_records)
            checks_passed["category_migration"] = ok_mig
            all_errors.extend(err_mig)
        else:
            checks_passed["category_migration"] = False
            all_errors.append("REVIEW_CATEGORY_MIGRATION_CROSSWALK.jsonl missing")

        # 3. Queue Semantic Parity
        if not parity_file.exists():
            parity_file = self.project_root / "project_state/tasks/TZ-0046-typed-review-universe-semantic-reconciliation/REVIEW_QUEUE_SEMANTIC_PARITY.json"
        if parity_file.exists():
            with open(parity_file, "r", encoding="utf-8") as f:
                parity_data = json.load(f)
            ok_par, err_par = self.validate_queue_semantic_parity(parity_data)
            checks_passed["queue_semantic_parity"] = ok_par
            all_errors.extend(err_par)
        else:
            checks_passed["queue_semantic_parity"] = False
            all_errors.append("REVIEW_QUEUE_SEMANTIC_PARITY.json missing")

        # 4. Exclusion Integrity
        if not exclusion_file.exists():
            exclusion_file = self.project_root / "project_state/tasks/TZ-0046-typed-review-universe-semantic-reconciliation/EXCLUSION_SEMANTIC_INTEGRITY.jsonl"
        if exclusion_file.exists():
            with open(exclusion_file, "r", encoding="utf-8") as f:
                exclusion_records = [json.loads(line) for line in f]
            ok_exc, err_exc = self.validate_exclusion_integrity(exclusion_records)
            checks_passed["exclusion_integrity"] = ok_exc
            all_errors.extend(err_exc)
        else:
            checks_passed["exclusion_integrity"] = False
            all_errors.append("EXCLUSION_SEMANTIC_INTEGRITY.jsonl missing")

        # 5. Scientific Claims
        claim_file = self.project_root / "project_state/tasks/TZ-0043-scientific-corpus-evidence-reconciliation/SCIENTIFIC_CLAIM_VERIFICATION_MATRIX.jsonl"
        if claim_file.exists():
            with open(claim_file, "r", encoding="utf-8") as f:
                claim_records = [json.loads(line) for line in f]
            ok_sci, err_sci = self.validate_scientific_claims_semantics(claim_records, total_works_count=93)
            checks_passed["scientific_claims_semantics"] = ok_sci
            all_errors.extend(err_sci)
        else:
            checks_passed["scientific_claims_semantics"] = False
            all_errors.append("SCIENTIFIC_CLAIM_VERIFICATION_MATRIX.jsonl missing")

        # 6. Source Locator Privacy
        if reconstruction_file.exists():
            ok_priv, err_priv = self.validate_source_locator_privacy(reconstruction_records)
            checks_passed["source_locator_privacy"] = ok_priv
            all_errors.extend(err_priv)

        # 7. Provenance Graph Integrity
        graph_file = task_dir / "CANONICAL_PROVENANCE_GRAPH.jsonl"
        if not graph_file.exists():
            graph_file = task_dir / "TYPED_PROVENANCE_GRAPH.jsonl"
        if not graph_file.exists():
            staging_graph = self.project_root / "inputs" / "source_staging" / "CANONICAL_PROVENANCE_GRAPH.jsonl"
            if staging_graph.exists():
                graph_file = staging_graph
        if graph_file.exists():
            with open(graph_file, "r", encoding="utf-8") as f:
                graph_records = [json.loads(line) for line in f if line.strip()]
            ok_graph, err_graph = self.validate_provenance_graph(graph_records)
            checks_passed["provenance_graph_integrity"] = ok_graph
            all_errors.extend(err_graph)
        else:
            checks_passed["provenance_graph_integrity"] = False
            all_errors.append("TYPED_PROVENANCE_GRAPH.jsonl missing")

        overall_verdict = "SEMANTIC_INTEGRITY_VERIFIED" if len(all_errors) == 0 else "SEMANTIC_INTEGRITY_REJECTED"

        return {
            "validator": "SemanticIntegrityValidator",
            "version": self.CONTRACT_VERSION,
            "verdict": overall_verdict,
            "checks": checks_passed,
            "total_errors": len(all_errors),
            "errors": all_errors,
        }
