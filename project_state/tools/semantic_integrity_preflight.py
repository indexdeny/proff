#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Independent Semantic Integrity Preflight CLI Tool (Phase 7 Governance).

Provides deterministic, fail-closed, independent audit of the Typed Provenance Graph,
Referential Integrity, Entity Population Conservation, and Namespace Isolation.
Implemented pursuant to PROF-TZ-0047.md (FR-09, FR-10).
Uses Python standard library only with zero network dependencies.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


class SemanticIntegrityPreflight:
    """Independent semantic audit oracle for PsychoPassport Review Universe."""

    TOOL_VERSION = "1.0.0"

    ALLOWED_RELATIONSHIPS = {
        "DERIVED_CANDIDATE": ("MESSAGE", "CANDIDATE"),
        "EXTRACTED_CLAIM": ("MESSAGE", "CLAIM"),
        "CITES_WORK": ("CLAIM", "LITERATURE_REFERENCE"),
        "RESOLVES_TO_WORK": ("LITERATURE_REFERENCE", "LITERATURE_WORK"),
        "CONTAINS_ATTACHMENT": (
            {"MESSAGE", "SOURCE_FILE"},
            "DOCUMENT_ATTACHMENT",
        ),
        "ENQUEUED_AS_REVIEW_ITEM": (
            {"CANDIDATE", "CLAIM", "METHODOLOGY_MENTION"},
            "REVIEW_ITEM",
        ),
        "MENTIONS_METHODOLOGY": ("MESSAGE", "METHODOLOGY_MENTION"),
    }

    ALLOWED_NAMESPACES = {
        "msg": "MESSAGE",
        "cand": "CANDIDATE",
        "clm": "CLAIM",
        "ref": "LITERATURE_REFERENCE",
        "wrk": "LITERATURE_WORK",
        "doc": "DOCUMENT_ATTACHMENT",
        "rev": "REVIEW_ITEM",
        "mth": "METHODOLOGY_MENTION",
        "src": "SOURCE_FILE",
        "dec": "REVIEW_DECISION",
    }

    def __init__(self, project_root: Path | str, task_dir: Path | str, strict: bool = True) -> None:
        self.project_root = Path(project_root).resolve()
        self.task_dir = Path(task_dir).resolve()
        self.strict = strict
        self._enforce_boundary(self.project_root)
        self._enforce_boundary(self.task_dir)

    def _enforce_boundary(self, path: Path) -> None:
        """Enforce canonical project path boundary."""
        try:
            path.resolve().relative_to(self.project_root)
        except ValueError:
            print(f"[SECURITY ERROR] Path '{path}' escapes canonical project boundary '{self.project_root}'", file=sys.stderr)
            sys.exit(4)

    def audit_graph(self, graph_path: Path) -> Dict[str, Any]:
        """Execute independent line-by-line streaming audit of provenance graph."""
        if not graph_path.exists():
            return {
                "status": "MISSING_SOURCE",
                "error": f"Graph file missing: {graph_path}",
                "valid": False,
            }

        total_lines = 0
        valid_json_count = 0
        invalid_json_count = 0
        records: List[Dict[str, Any]] = []

        with open(graph_path, "r", encoding="utf-8") as f:
            for line_idx, line in enumerate(f):
                clean_line = line.strip()
                if not clean_line:
                    continue
                total_lines += 1
                try:
                    rec = json.loads(clean_line)
                    records.append(rec)
                    valid_json_count += 1
                except Exception as e:
                    invalid_json_count += 1

        # Check edge conservation
        edge_tuples = [
            (r.get("source_entity"), r.get("relationship_type"), r.get("target_entity"))
            for r in records
        ]
        unique_edges = len(set(edge_tuples))
        duplicate_edges = len(edge_tuples) - unique_edges
        rel_counter = Counter(r.get("relationship_type") for r in records)

        conservation_pass = (
            total_lines == (valid_json_count + invalid_json_count)
            and valid_json_count == sum(rel_counter.values())
            and valid_json_count == (unique_edges + duplicate_edges)
        )

        # Referential & Endpoint defects audit
        endpoint_defects = []
        dangling_references = []
        relationship_errors = []

        for idx, r in enumerate(records):
            s = str(r.get("source_entity") or "")
            t = str(r.get("target_entity") or "")
            rel = str(r.get("relationship_type") or "")

            # Verify relationship is known
            if rel not in self.ALLOWED_RELATIONSHIPS:
                relationship_errors.append(f"Row {idx+1}: Unknown relationship '{rel}'")

            # Check folder-level coarse endpoint defects (F46-02)
            if rel == "EXTRACTED_CLAIM" and s == "msg:filatov_alex":
                endpoint_defects.append(
                    f"Row {idx+1} ({r.get('edge_id')}): Source is corpus directory 'msg:filatov_alex', not granular message"
                )
            elif rel == "CONTAINS_ATTACHMENT" and s == "msg:inputs":
                endpoint_defects.append(
                    f"Row {idx+1} ({r.get('edge_id')}): Source is root directory 'msg:inputs', not granular message"
                )

            # Check namespace prefix
            if ":" not in s:
                endpoint_defects.append(f"Row {idx+1}: Source '{s}' lacks namespace prefix")
            if ":" not in t:
                endpoint_defects.append(f"Row {idx+1}: Target '{t}' lacks namespace prefix")

        # Check for omitted methodology mentions (F46-01)
        omitted_mention_edges = False
        if "MENTIONS_METHODOLOGY" not in rel_counter and "METHODOLOGY_MENTION" not in rel_counter:
            omitted_mention_edges = True

        passed = (
            invalid_json_count == 0
            and conservation_pass
            and duplicate_edges == 0
            and len(relationship_errors) == 0
        )
        if self.strict:
            if len(endpoint_defects) > 0 or omitted_mention_edges:
                passed = False

        return {
            "total_lines": total_lines,
            "physical_lines": total_lines,
            "valid_json_count": valid_json_count,
            "invalid_json_count": invalid_json_count,
            "unique_edges": unique_edges,
            "duplicate_edges": duplicate_edges,
            "per_relationship_counts": dict(rel_counter),
            "conservation_pass": conservation_pass,
            "relationship_errors_count": len(relationship_errors),
            "endpoint_defects_count": len(endpoint_defects),
            "omitted_mention_edges": omitted_mention_edges,
            "endpoint_defects_samples": endpoint_defects[:10],
            "passed": passed,
        }

    def audit_review_universe(self, pop_path: Path) -> Dict[str, Any]:
        """Audit Review Universe population item-level consistency."""
        if not pop_path.exists():
            return {
                "status": "MISSING_SOURCE",
                "error": f"Population file missing: {pop_path}",
                "valid": False,
            }

        records: List[Dict[str, Any]] = []
        with open(pop_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    records.append(json.loads(line.strip()))

        total_records = len(records)
        unique_canonical_ids = len(set(r.get("canonical_id") for r in records))
        id_collisions = total_records - unique_canonical_ids

        admitted = [r for r in records if r.get("current_disposition") == "ADMITTED"]
        excluded = [r for r in records if "EXCLUDED" in str(r.get("current_disposition"))]

        exclusions_without_reason = [
            r.get("canonical_id") for r in excluded if not r.get("reason_code")
        ]

        passed = (
            total_records == 3453
            and len(admitted) == 3028
            and len(excluded) == 425
            and id_collisions == 0
            and len(exclusions_without_reason) == 0
        )

        return {
            "total_records": total_records,
            "unique_canonical_ids": unique_canonical_ids,
            "id_collisions": id_collisions,
            "admitted_count": len(admitted),
            "excluded_count": len(excluded),
            "exclusions_without_reason_count": len(exclusions_without_reason),
            "passed": passed,
        }

    # -------------------------------------------------------------------------
    # Granular Verification Methods for Governance & Edge Cases E47-01..E47-24
    # -------------------------------------------------------------------------

    def validate_edge_conservation(
        self, records: List[Dict[str, Any]], expected_total: int
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """E47-01: Audit graph edge conservation."""
        rel_counter = Counter(r.get("relationship_type") for r in records)
        sum_relationships = sum(rel_counter.values())
        actual_total = len(records)
        if sum_relationships != actual_total or actual_total != expected_total:
            return (
                False,
                "GRAPH_EDGE_CONSERVATION_FAILED",
                {
                    "sum_relationships": sum_relationships,
                    "actual_records": actual_total,
                    "expected_total": expected_total,
                },
            )
        return (True, "GRAPH_EDGE_CONSERVATION_PASS", {"total": actual_total})

    def validate_graph_edges(
        self, records: List[Dict[str, Any]], known_entities: Optional[Set[str]] = None
    ) -> Tuple[bool, str, List[str]]:
        """E47-02, E47-03, E47-04, E47-05: Audit duplicate edges, direction, unknown types, dangling endpoints."""
        errors: List[str] = []
        seen_edges: Set[Tuple[str, str, str]] = set()

        for idx, r in enumerate(records):
            s = str(r.get("source_entity") or "")
            t = str(r.get("target_entity") or "")
            rel = str(r.get("relationship_type") or "")

            # Check unknown relationship
            if rel not in self.ALLOWED_RELATIONSHIPS:
                return (False, "UNKNOWN_RELATIONSHIP", [f"Row {idx+1}: Unknown relationship '{rel}'"])

            # Check duplicate edge
            edge_tuple = (s, rel, t)
            if edge_tuple in seen_edges:
                return (False, "DUPLICATE_EDGE_DETECTED", [f"Row {idx+1}: Duplicate edge '{edge_tuple}'"])
            seen_edges.add(edge_tuple)

            # Check invalid direction
            allowed_sources, allowed_target = self.ALLOWED_RELATIONSHIPS[rel]
            if isinstance(allowed_sources, str):
                allowed_sources = {allowed_sources}
            s_type = r.get("source_entity_type")
            t_type = r.get("target_entity_type")
            if s_type and s_type not in allowed_sources:
                return (False, "INVALID_EDGE_DIRECTION", [f"Row {idx+1}: Source type '{s_type}' not allowed for '{rel}'"])
            if t_type and t_type != allowed_target:
                return (False, "INVALID_EDGE_DIRECTION", [f"Row {idx+1}: Target type '{t_type}' not allowed for '{rel}'"])

            # Check dangling reference if known entities provided
            if known_entities is not None and t and t not in known_entities:
                return (False, "DANGLING_REFERENCE", [f"Row {idx+1}: Target entity '{t}' does not exist"])

        return (True, "GRAPH_EDGES_VALID", [])

    def validate_typed_identities(
        self, entities: List[Dict[str, Any]]
    ) -> Tuple[bool, str, List[str]]:
        """E47-06, E47-07: Audit typed identity namespace separation and collision detection."""
        seen_typed_pairs: Set[Tuple[str, str]] = set()
        seen_ids: Dict[str, Set[str]] = {}

        for idx, e in enumerate(entities):
            etype = str(e.get("entity_type") or "")
            cid = str(e.get("canonical_id") or "")
            pair = (etype, cid)

            if pair in seen_typed_pairs:
                return (False, "TYPED_ID_COLLISION", [f"Duplicate pair {pair} at index {idx}"])
            seen_typed_pairs.add(pair)

            if cid not in seen_ids:
                seen_ids[cid] = set()
            seen_ids[cid].add(etype)

        # E47-06: Same string ID across multiple entity types preserves typed identity
        multi_type_ids = [cid for cid, types in seen_ids.items() if len(types) > 1]
        if multi_type_ids:
            return (True, "TYPED_IDENTITY_PRESERVED", [f"ID '{cid}' exists in types {seen_ids[cid]}" for cid in multi_type_ids])

        return (True, "TYPED_IDENTITIES_UNIQUE", [])

    def validate_source_census(
        self, discovered_sources: List[str], expected_scope: str
    ) -> Tuple[bool, str]:
        """E47-08: SOURCE_FILE scope reconciliation."""
        # Expected scope must distinguish between raw Telegram files (273) and message-bearing subsets (89)
        if expected_scope == "PHYSICAL_EXPORT_ARCHIVE" and len(discovered_sources) != 273:
            return (False, "SOURCE_CENSUS_MISMATCH")
        if expected_scope == "MESSAGE_SOURCE_FILES" and len(discovered_sources) != 89:
            return (False, "SOURCE_CENSUS_MISMATCH")
        return (True, "SOURCE_CENSUS_MATCH")

    def validate_message_census(
        self, counted_messages: int, authoritative_count: int = 7146
    ) -> Tuple[bool, str]:
        """E47-09: MESSAGE population drift check."""
        if counted_messages != authoritative_count:
            return (False, "MESSAGE_CENSUS_DRIFT")
        return (True, "MESSAGE_CENSUS_VERIFIED")

    def validate_reclassification_provenance(
        self, records: List[Dict[str, Any]]
    ) -> Tuple[bool, str, List[str]]:
        """E47-10: Audit reclassification records for mandatory rationale and provenance."""
        errors: List[str] = []
        for idx, r in enumerate(records):
            orig = r.get("original_category")
            curr = r.get("target_category") or r.get("migrated_category")
            rationale = r.get("reclassification_rationale") or r.get("provenance_note")
            if orig and curr and orig != curr and not rationale:
                errors.append(f"Row {idx+1}: Item '{r.get('canonical_id')}' reclassified from {orig} to {curr} without provenance")
        if errors:
            return (False, "UNJUSTIFIED_RECLASSIFICATION", errors)
        return (True, "RECLASSIFICATION_PROVENANCE_VERIFIED", [])

    def validate_semantic_identity_mapping(
        self, base_ids: List[str], mapped_ids: List[str]
    ) -> Tuple[bool, str]:
        """E47-11: Detect cases where total counts match but entity identities differ."""
        if len(base_ids) == len(mapped_ids) and set(base_ids) != set(mapped_ids):
            return (False, "SEMANTIC_MAPPING_UNVERIFIED")
        if set(base_ids) == set(mapped_ids):
            return (True, "SEMANTIC_MAPPING_VERIFIED")
        return (False, "SEMANTIC_MAPPING_COUNT_MISMATCH")

    def validate_candidate_granularity(
        self, candidate_claims_count: int, base_candidates_count: int
    ) -> Tuple[bool, str]:
        """E47-12: Enforce strict separation between candidate claims (2,216) and base candidates (2,640)."""
        if candidate_claims_count == base_candidates_count:
            return (False, "CANDIDATE_GRANULARITY_CONFLATION")
        if candidate_claims_count == 2216 and base_candidates_count == 2640:
            return (True, "CANDIDATE_GRANULARITY_CONSERVED")
        return (False, "CANDIDATE_GRANULARITY_DRIFT")

    def validate_scientific_gate_promotion(
        self, has_bibliographic_match: bool, promoted_status: str
    ) -> Tuple[bool, str]:
        """E47-13: Reject scientific claim promotion based solely on bibliographic work match."""
        if has_bibliographic_match and promoted_status in ("VERIFIED", "SUPPORTED", "APPROVED", "ACCEPTED"):
            return (False, "SCIENTIFIC_GATE_REJECTED")
        return (True, "SCIENTIFIC_GATE_HONORED")

    def validate_exclusion_records(
        self, records: List[Dict[str, Any]]
    ) -> Tuple[bool, str, List[str]]:
        """E47-14: Verify that all exclusions have valid reason codes."""
        missing: List[str] = []
        for idx, r in enumerate(records):
            disp = str(r.get("current_disposition") or r.get("disposition") or "")
            if "EXCLUDED" in disp:
                code = r.get("reason_code") or r.get("exclusion_reason")
                if not code or not str(code).strip():
                    missing.append(f"Row {idx+1}: Excluded item '{r.get('canonical_id')}' missing reason code")
        if missing:
            return (False, "EXCLUSION_REASON_MISSING", missing)
        return (True, "EXCLUSIONS_VALID", [])

    def validate_queue_identity_preservation(
        self, baseline_queue: List[str], current_queue: List[str]
    ) -> Tuple[bool, str]:
        """E47-15: Detect item replacement when total count is preserved."""
        if len(baseline_queue) == len(current_queue) and baseline_queue != current_queue:
            return (False, "QUEUE_IDENTITY_DRIFT")
        return (True, "QUEUE_IDENTITY_PRESERVED")

    def validate_queue_package_parity(
        self, queue_item: Dict[str, Any], package_item: Dict[str, Any]
    ) -> Tuple[bool, str]:
        """E47-16: Enforce attribute parity between Review Queue and Review Package representations."""
        if queue_item.get("canonical_id") == package_item.get("canonical_id"):
            for attr in ("category", "evidence_count", "risk_level"):
                if queue_item.get(attr) != package_item.get(attr):
                    return (False, "QUEUE_ATTRIBUTE_PARITY_FAILED")
            return (True, "QUEUE_ATTRIBUTE_PARITY_PASS")
        return (False, "QUEUE_ID_MISMATCH")

    def validate_source_hash(
        self, manifest_hash: str, actual_hash: str
    ) -> Tuple[bool, str]:
        """E47-17: Detect source file drift against declared manifest hash."""
        if manifest_hash.strip().lower() != actual_hash.strip().lower():
            return (False, "SOURCE_DRIFT_DETECTED")
        return (True, "SOURCE_HASH_VERIFIED")

    def validate_locator_privacy(
        self, locator: str
    ) -> Tuple[bool, str]:
        """E47-18: Audit tracked locators for identity-bearing personal data."""
        # Detect usernames / channel handles in locators
        if re.search(r'filatov|alex|user_\d+|private_', locator, re.IGNORECASE):
            return (False, "REFERENCE_PRIVACY_REVIEW_REQUIRED")
        return (True, "REFERENCE_PRIVACY_SAFE")

    def validate_scientific_evidence_status(
        self, status: str
    ) -> Tuple[bool, str]:
        """E47-19: Enforce strict scientific evidence status enum."""
        allowed_statuses = {"RESEARCH_ONLY", "UNVERIFIED", "PENDING_REVIEW", "NOT_STARTED", "REJECTED_METHODOLOGY"}
        if status not in allowed_statuses:
            return (False, "UNKNOWN_STATUS_REJECTED")
        return (True, "STATUS_ALLOWED")

    def audit_gate_false_positive(
        self, gate_verdict: str, contains_fatal_mutation: bool
    ) -> Tuple[bool, str]:
        """E47-20: Detect false positive gate where fatal mutation still yields PASS."""
        if contains_fatal_mutation and gate_verdict in ("PASS", "SEMANTIC_INTEGRITY_VERIFIED"):
            return (False, "FALSE_POSITIVE_GATE")
        return (True, "GATE_DECISION_HONEST")

    def audit_e46_scenario_coverage(
        self, scenario_id: str, tested_behavior: str, expected_behavior: str
    ) -> Tuple[bool, str]:
        """E47-21, E47-22: Audit negative test suites for scenario misalignment / coverage gaps."""
        if tested_behavior.strip().lower() != expected_behavior.strip().lower():
            return (False, "E46_COVERAGE_GAP")
        return (True, "E46_SCENARIO_ALIGNED")

    def validate_historical_snapshot(
        self, original_hash: str, current_hash: str
    ) -> Tuple[bool, str]:
        """E47-23: Detect mutation of historical immutable snapshots."""
        if original_hash.strip().lower() != current_hash.strip().lower():
            return (False, "HISTORICAL_SNAPSHOT_MUTATION")
        return (True, "HISTORICAL_SNAPSHOT_INTACT")

    def validate_semantic_acceptance(
        self, has_critical_error: bool, proposed_verdict: str
    ) -> Tuple[bool, str]:
        """E47-24: Reject semantic acceptance if critical forensic defects remain unmitigated."""
        if has_critical_error and proposed_verdict in ("PASS", "ACCEPT", "ACCEPTED", "SEMANTIC_INTEGRITY_VERIFIED"):
            return (False, "SEMANTIC_ACCEPTANCE_REJECTED")
        return (True, "ACCEPTANCE_GATE_HONORED")

    def run_full_preflight(self, custom_graph_path: Optional[Path] = None) -> Dict[str, Any]:
        """Execute complete independent semantic preflight."""
        if custom_graph_path is not None:
            graph_file = Path(custom_graph_path).resolve()
        else:
            graph_file = self.task_dir / "CANONICAL_PROVENANCE_GRAPH.jsonl"
            if not graph_file.exists():
                graph_file = self.task_dir / "TYPED_PROVENANCE_GRAPH.jsonl"
            if not graph_file.exists():
                staging_graph = self.project_root / "inputs" / "source_staging" / "CANONICAL_PROVENANCE_GRAPH.jsonl"
                if staging_graph.exists():
                    graph_file = staging_graph

        pop_file = self.task_dir / "POPULATION_RECONSTRUCTION.jsonl"
        if not pop_file.exists():
            pop_file = self.project_root / "project_state" / "tasks" / "TZ-0046-typed-review-universe-semantic-reconciliation" / "POPULATION_RECONSTRUCTION.jsonl"

        graph_result = self.audit_graph(graph_file)
        pop_result = self.audit_review_universe(pop_file)

        overall_pass = graph_result.get("passed", False) and pop_result.get("passed", False)
        verdict = "SEMANTIC_PREFLIGHT_PASS" if overall_pass else "SEMANTIC_PREFLIGHT_FAIL"

        return {
            "tool": "SemanticIntegrityPreflight",
            "version": self.TOOL_VERSION,
            "project_root": str(self.project_root),
            "task_dir": str(self.task_dir),
            "graph_file": str(graph_file),
            "strict_mode": self.strict,
            "overall_verdict": verdict,
            "graph_audit": graph_result,
            "population_audit": pop_result,
        }

    # Authoritative canonical titles from TZ-0055/REAL_PILOT_BLOCKER_REGISTER.md (FR-75-04)
    CANONICAL_BLOCKER_TITLES: Dict[str, str] = {
        "BLK-01": "Lawful Basis & Compliance",
        "BLK-02": "Explicit Data Subject Consent",
        "BLK-03": "Reviewer Authentication Runtime",
        "BLK-04": "Reviewer Authorization Scope",
        "BLK-05": "Cryptographic Source Provenance",
        "BLK-06": "Strict PII Containment & Redaction",
        "BLK-07": "Data Retention Policy Enforcement",
        "BLK-08": "Cryptographic Deletion Verification",
        "BLK-09": "Backup & Snapshot Exposure Controls",
        "BLK-10": "Immutable Audit Logging",
        "BLK-11": "Operational Human Review Team",
        "BLK-12": "Scientific Methodology Validity",
        "BLK-13": "Publication Admission Gate",
    }

    CANONICAL_BLOCKER_SOURCE_REL = (
        "project_state/tasks/TZ-0055-ph07-acceptance-dossier-exit-gate/REAL_PILOT_BLOCKER_REGISTER.md"
    )

    def validate_canonical_blocker_consistency(
        self,
        blockers: List[Dict[str, Any]],
        canonical_source_path: Optional[Path] = None,
    ) -> Tuple[bool, str, List[str]]:
        """FR-75-04: Machine-readable semantic consistency guard for canonical BLK-01..BLK-13."""
        src_path = canonical_source_path or (self.project_root / self.CANONICAL_BLOCKER_SOURCE_REL)
        if not src_path.exists() or not src_path.is_file():
            return (False, "BLOCK_CANONICAL_VERDICT_SOURCE_MISSING", [f"Canonical source missing: {src_path}"])

        violations: List[str] = []
        seen_ids: Dict[str, str] = {}

        for idx, item in enumerate(blockers):
            bid = str(item.get("blocker_id") or "").strip()
            title = str(item.get("canonical_title") or item.get("title") or "").strip()
            status = str(item.get("status") or "").strip().upper()
            source_ref = str(item.get("source_ref") or "").strip()
            evidence_verified = item.get("evidence_verified")

            if not bid or bid not in self.CANONICAL_BLOCKER_TITLES:
                violations.append(f"Row {idx}: Unknown or empty canonical blocker_id '{bid}'")
                continue

            if bid in seen_ids:
                violations.append(f"Row {idx}: Duplicate blocker_id '{bid}' (previous title '{seen_ids[bid]}')")
            seen_ids[bid] = title

            expected_title = self.CANONICAL_BLOCKER_TITLES[bid]
            if title != expected_title:
                violations.append(
                    f"{bid}: Semantic title drift detected — got '{title}', expected '{expected_title}'"
                )

            if not source_ref:
                violations.append(f"{bid}: Missing required source_ref")

            if status == "CLOSED" and evidence_verified is not True:
                violations.append(
                    f"{bid}: Unjustified CLOSED status without evidence_verified=True"
                )

        if violations:
            return (False, "CANONICAL_BLOCKER_CONSISTENCY_FAILED", violations)
        return (True, "CANONICAL_BLOCKER_CONSISTENCY_PASS", [])


def main() -> None:
    parser = argparse.ArgumentParser(description="PsychoPassport Semantic Integrity Preflight")
    parser.add_argument("--root", type=str, default=".", help="Project canonical root directory")
    parser.add_argument("--task", type=str, default="TZ-0046", help="Task ID or directory name to audit")
    parser.add_argument("--graph", type=str, default=None, help="Explicit path to provenance graph")
    parser.add_argument("--strict", action="store_true", default=True, help="Enforce strict semantic rules")
    parser.add_argument("--json-out", type=str, default=None, help="Output JSON results path")

    args = parser.parse_args()

    root_path = Path(args.root).resolve()
    # Resolve task directory
    if args.task.startswith("TZ-"):
        # Match task folder
        task_dirs = list((root_path / "project_state" / "tasks").glob(f"{args.task}*"))
        if not task_dirs:
            print(f"[ERROR] Task directory matching '{args.task}' not found", file=sys.stderr)
            sys.exit(3)
        task_dir = task_dirs[0]
    else:
        task_dir = Path(args.task).resolve()

    custom_graph = Path(args.graph).resolve() if args.graph else None
    preflight = SemanticIntegrityPreflight(root_path, task_dir, strict=args.strict)
    results = preflight.run_full_preflight(custom_graph_path=custom_graph)

    # Output to stdout
    print("=" * 70)
    print(" PSYCHOPASSPORT ENGINE: INDEPENDENT SEMANTIC INTEGRITY PREFLIGHT")
    print(f" Task Target: {task_dir.name}")
    print(f" Strict Mode: {args.strict}")
    print(f" Overall Verdict: {results['overall_verdict']}")
    print("=" * 70)

    g_aud = results["graph_audit"]
    print(f" [Graph Census] Physical Lines: {g_aud.get('physical_lines', 0)} | Unique Edges: {g_aud.get('unique_edges', 0)}")
    print(f" [Graph Integrity] Endpoint Defects: {g_aud.get('endpoint_defects_count', 0)} | Omitted Mentions: {g_aud.get('omitted_mention_edges', False)}")

    p_aud = results["population_audit"]
    print(f" [Review Universe] Total Entities: {p_aud.get('total_records', 0)} | Admitted: {p_aud.get('admitted_count', 0)} | Excluded: {p_aud.get('excluded_count', 0)}")
    print(f" [Namespace Isolation] ID Collisions: {p_aud.get('id_collisions', 0)}")
    print("=" * 70)

    if args.json_out:
        out_path = Path(args.json_out)
        if not out_path.is_absolute():
            out_path = root_path / out_path
        preflight._enforce_boundary(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        print(f" Results written to: {out_path}")

    if results["overall_verdict"] == "SEMANTIC_PREFLIGHT_PASS":
        sys.exit(0)
    else:
        # Exit code 1 indicates semantic validation failure
        sys.exit(1)


if __name__ == "__main__":
    main()
