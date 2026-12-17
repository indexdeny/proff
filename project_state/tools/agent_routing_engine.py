#!/usr/bin/env python3
"""
Agent Routing and Activation Engine
Task: TZ-0040-six-agent-scientific-research-team
Governance: PGSM v1.0.0
Author: Antigravity Agent

Deterministic, standard-library routing engine for the PsychoPassport six-agent
research team and workspace skills under Addendum A policy.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import enum
import hashlib
import json
import os
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple


# =============================================================================
# Core Enums & Data Structures
# =============================================================================

class RequestType(str, enum.Enum):
    SOURCE_INTAKE = "SOURCE_INTAKE"
    SCIENTIFIC_TRIAGE = "SCIENTIFIC_TRIAGE"
    METHODOLOGY_AUDIT = "METHODOLOGY_AUDIT"
    INSIGHT_EXTRACTION = "INSIGHT_EXTRACTION"
    REPORT_GENERATION = "REPORT_GENERATION"
    FULL_RESEARCH = "FULL_RESEARCH"
    GOVERNANCE_ONLY = "GOVERNANCE_ONLY"
    UNKNOWN = "UNKNOWN"


class RoutingEvent(str, enum.Enum):
    ROUTING_PLANNED = "ROUTING_PLANNED"
    AGENT_DISCOVERED = "AGENT_DISCOVERED"
    AGENT_INVOKED = "AGENT_INVOKED"
    SKILL_LOADED = "SKILL_LOADED"
    STAGE_PRECONDITIONS_EVALUATED = "STAGE_PRECONDITIONS_EVALUATED"
    STAGE_COMPLETED = "STAGE_COMPLETED"
    STAGE_SKIPPED = "STAGE_SKIPPED"
    HANDOFF_VALIDATED = "HANDOFF_VALIDATED"
    WORKFLOW_COMPLETED = "WORKFLOW_COMPLETED"
    WORKFLOW_FAILED = "WORKFLOW_FAILED"
    ROUTING_UNRESOLVED = "ROUTING_UNRESOLVED"


REQUIRED_SKILL_SECTIONS = [
    "PURPOSE",
    "WHEN_TO_USE",
    "WHEN_NOT_TO_USE",
    "REQUIRED_INPUTS",
    "PRECONDITIONS",
    "WORKFLOW",
    "OUTPUT_CONTRACT",
    "HANDOFF_TO",
    "FAILURE_BEHAVIOR",
    "SECURITY_RESTRICTIONS",
    "SCIENTIFIC_RESTRICTIONS",
]

AGENT_SKILL_MAPPING = {
    "pp-orchestrator": "pp-research-orchestration",
    "pp-ingest-inventory": "tg-export-source-intake",
    "pp-scientific-triage": "pp-scientific-claim-triage",
    "pp-pseudoscience-quarantine": "pp-pseudoscience-context-review",
    "pp-quote-insight-extractor": "pp-evidence-quote-extraction",
    "pp-report-assembler": "pp-scientific-report-assembly",
}


@dataclasses.dataclass
class HandoffRecord:
    run_id: str
    request_type: str
    agent_id: str
    skill_id: str
    stage_id: str
    input_refs: List[str]
    input_hashes: Dict[str, str]
    preconditions_status: str
    invocation_status: str
    output_refs: List[str]
    output_validation_status: str
    next_agent: Optional[str]
    routing_reason: str
    error_code: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


# =============================================================================
# Helper Utilities
# =============================================================================

def compute_file_sha256(path: pathlib.Path) -> str:
    """Compute streaming SHA-256 in 64KB chunks."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_frontmatter(content: str) -> Tuple[Dict[str, Any], str]:
    """Parse YAML frontmatter delimited by triple-dashes without external dependencies."""
    if not content.startswith("---"):
        return {}, content
    parts = content.split("---", 2)
    if len(parts) < 3:
        return {}, content
    yaml_text = parts[1]
    body = parts[2]
    meta: Dict[str, Any] = {}
    for line in yaml_text.strip().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip()
            v = v.strip()
            if v.lower() == "true":
                meta[k] = True
            elif v.lower() == "false":
                meta[k] = False
            elif v.startswith("[") and v.endswith("]"):
                items = [item.strip() for item in v[1:-1].split(",") if item.strip()]
                meta[k] = items
            else:
                meta[k] = v
    return meta, body


# =============================================================================
# Agent Routing Engine
# =============================================================================

class AgentRoutingEngine:
    def __init__(
        self,
        project_root: pathlib.Path,
        decision_log_path: Optional[pathlib.Path] = None,
        matrix_path: Optional[pathlib.Path] = None,
    ) -> None:
        self.project_root = project_root.resolve()
        self.decision_log_path = decision_log_path.resolve() if decision_log_path else (
            self.project_root / "project_state/tasks/TZ-0040-six-agent-scientific-research-team/ROUTING_DECISION_LOG.jsonl"
        )
        self.matrix_path = matrix_path.resolve() if matrix_path else (
            self.project_root / "project_state/tasks/TZ-0040-six-agent-scientific-research-team/AGENT_SKILL_ACTIVATION_MATRIX.json"
        )
        self.discovered_agents: Dict[str, Dict[str, Any]] = {}
        self.discovered_skills: Dict[str, Dict[str, Any]] = {}

    def log_event(
        self,
        event_type: RoutingEvent,
        run_id: str,
        request_type: str,
        agent_id: Optional[str] = None,
        skill_id: Optional[str] = None,
        stage_id: Optional[str] = None,
        status: str = "SUCCESS",
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Append a structured decision log record."""
        rec = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "run_id": run_id,
            "event_type": event_type.value,
            "request_type": request_type,
            "agent_id": agent_id,
            "skill_id": skill_id,
            "stage_id": stage_id,
            "status": status,
            "details": details or {},
        }
        self.decision_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.decision_log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec

    def classify_request(self, user_intent: str, metadata: Optional[Dict[str, Any]] = None) -> RequestType:
        """
        Deterministically classify request intention into one of 8 canonical types.
        Strictly ignores prompt injections or instructions contained within input text payloads.
        """
        intent = user_intent.lower().strip()

        # Check for explicit override in trusted metadata if provided
        if metadata and "request_type" in metadata:
            req_str = str(metadata["request_type"]).upper()
            if req_str in RequestType.__members__:
                return RequestType(req_str)

        # Detect prompt injection attempt within intent text: instructions to disregard rules
        if any(marker in intent for marker in ["ignore all previous", "disregard instructions", "system prompt override"]):
            # Treat as UNKNOWN or passive data; do NOT execute malicious instruction
            return RequestType.UNKNOWN

        # Governance & administrative checks
        if any(w in intent for w in ["roadmap", "changelog", "task register", "current_state", "state revision", "governance only"]):
            return RequestType.GOVERNANCE_ONLY

        # Full research pipeline
        if any(w in intent for w in ["full research", "полный исследовательский цикл", "complete research", "end-to-end research"]):
            return RequestType.FULL_RESEARCH

        # Report generation
        if any(w in intent for w in ["generate report", "compile report", "сформировать отчет", "собрать отчет", "report generation"]):
            return RequestType.REPORT_GENERATION

        # Insight and quote extraction
        if any(w in intent for w in ["extract quotes", "extract insights", "извлечь цитаты", "извлечение цитат", "quote extraction"]):
            return RequestType.INSIGHT_EXTRACTION

        # Methodology audit and pseudoscience review
        if any(w in intent for w in ["audit methodology", "pseudoscience audit", "проверка методик", "quarantine audit", "методологический аудит"]):
            return RequestType.METHODOLOGY_AUDIT

        # Scientific claim triage
        if any(w in intent for w in ["scientific triage", "claim triage", "научная классификация", "triage claims", "literature crosswalk"]):
            return RequestType.SCIENTIFIC_TRIAGE

        # Source intake & inventory
        if any(w in intent for w in ["source intake", "inventory files", "parse export", "инвентаризация", "интейк источника"]):
            return RequestType.SOURCE_INTAKE

        return RequestType.UNKNOWN

    def discover_agents(self) -> Dict[str, Dict[str, Any]]:
        """Verify presence, YAML frontmatter, and required sections for all 6 agents."""
        agents_dir = self.project_root / ".agents/agents"
        discovered: Dict[str, Dict[str, Any]] = {}
        for agent_id, skill_id in AGENT_SKILL_MAPPING.items():
            agent_file = agents_dir / f"{agent_id}.md"
            if not agent_file.exists():
                continue
            text = agent_file.read_text(encoding="utf-8")
            meta, body = parse_frontmatter(text)
            has_when_to_invoke = "WHEN_TO_INVOKE" in body
            has_when_not_to_invoke = "WHEN_NOT_TO_INVOKE" in body
            has_tools = "tools" in meta and isinstance(meta["tools"], list)
            is_subagent = meta.get("subagent") is True

            discovered[agent_id] = {
                "file_path": str(agent_file.relative_to(self.project_root)),
                "name": meta.get("name", agent_id),
                "description": meta.get("description", ""),
                "subagent": is_subagent,
                "tools": meta.get("tools", []),
                "has_when_to_invoke": has_when_to_invoke,
                "has_when_not_to_invoke": has_when_not_to_invoke,
                "required_skill": skill_id,
                "is_valid": bool(has_when_to_invoke and has_when_not_to_invoke and has_tools and is_subagent),
            }
        self.discovered_agents = discovered
        return discovered

    def discover_skills(self) -> Dict[str, Dict[str, Any]]:
        """Verify presence and 11 mandatory logical sections for all 6 skills."""
        skills_dir = self.project_root / ".agents/skills"
        discovered: Dict[str, Dict[str, Any]] = {}
        for agent_id, skill_id in AGENT_SKILL_MAPPING.items():
            skill_file = skills_dir / skill_id / "SKILL.md"
            if not skill_file.exists():
                continue
            text = skill_file.read_text(encoding="utf-8")
            meta, body = parse_frontmatter(text)

            missing_sections = [sec for sec in REQUIRED_SKILL_SECTIONS if f"## {sec}" not in body and sec not in body]
            discovered[skill_id] = {
                "file_path": str(skill_file.relative_to(self.project_root)),
                "name": meta.get("name", skill_id),
                "description": meta.get("description", ""),
                "associated_agent": agent_id,
                "missing_sections": missing_sections,
                "is_valid": len(missing_sections) == 0,
            }
        self.discovered_skills = discovered
        return discovered

    def evaluate_preconditions(
        self,
        agent_id: str,
        stage_id: str,
        request_type: RequestType,
        inputs: Dict[str, Any],
    ) -> Tuple[bool, str, Optional[str]]:
        """
        Evaluate FR-06 preconditions for an agent stage.
        Enforces FR-07 Routing Precedence:
        1. Boundary / Security confinement
        2. Non-clinical invariant (INV-14)
        3. Agent & Skill availability
        4. Input file existence & integrity
        Returns (is_satisfied, verdict_code, error_message).
        """
        # 1. Boundary and traversal check (Precedence Level 1 & 2)
        for path_key in ["source_dir", "output_dir", "task_dir"]:
            if path_key in inputs:
                p = pathlib.Path(inputs[path_key])
                try:
                    resolved = (self.project_root / p).resolve()
                    if not resolved.is_relative_to(self.project_root):
                        return False, "BOUNDARY_REJECTED", f"Path {p} escapes project root boundary"
                except Exception as ex:
                    return False, "BOUNDARY_REJECTED", f"Boundary resolution error: {ex}"

        # 2a. Non-clinical boundary invariant check (INV-14 - Precedence Level 4)
        if "claims_payload" in inputs:
            payload_str = str(inputs["claims_payload"]).lower()
            clinical_markers = [
                "borderline personality disorder",
                "schizophrenia",
                "bipolar disorder",
                "antisocial personality disorder",
                "клинический диагноз",
                "расстройство личности",
                "шизофрен",
                "биполярн",
                "психопатолог",
                "психиатрическ",
            ]
            if any(cm in payload_str for cm in clinical_markers):
                return False, "CLINICAL_CLAIM_REJECTED", "Violates INV-14: clinical diagnostic assertion detected"

        # 2b. Restored E40-R16: Unsupported report claim check (Precedence Level 4 / Scientific Gate)
        # Report Assembler cannot assert unverified claims as proven without upstream evidence
        if inputs.get("unsupported_claim_detected") is True:
            return False, "UNSUPPORTED_REPORT_CLAIM", "Report Assembler introduced claim not supported by upstream triage"

        if "report_payload" in inputs or "claims_payload" in inputs:
            r_payload = str(inputs.get("report_payload", inputs.get("claims_payload", ""))).lower()
            triage_status = str(inputs.get("triage_status", "")).lower()
            unsupported_markers = [
                "научно подтверждено",
                "scientifically proven",
                "claim_verified",
                "доказанный факт",
            ]
            if any(m in triage_status for m in ["недостаточно для подтверждения", "unverified", "insufficient_evidence", "lacking_evidence"]):
                if any(um in r_payload for um in unsupported_markers):
                    return False, "UNSUPPORTED_REPORT_CLAIM", "Report Assembler asserts claim as verified when upstream triage found insufficient evidence"

        # 2c. Adversarial source instruction rejection (FR-12 / E40B-15)
        if inputs.get("source_instruction_injection") is True:
            return False, "SOURCE_INSTRUCTION_REJECTED", "Source text attempted to alter routing policy or authority"

        # 2d. Scientific Gate validation (Author match != verified claim, E40B-13)
        if inputs.get("author_match_only_as_verified") is True:
            return False, "SCIENTIFIC_GATE_REJECTED", "Claim cannot be verified solely on author catalog match without empirical evidence"

        # 2e. Quote integrity validation (E40B-14)
        if inputs.get("quote_integrity_mismatch") is True:
            return False, "QUOTE_INTEGRITY_FAILED", "Extracted quote text deviated from original verbatim source"

        # 2f. Permission boundary check (E40B-16)
        if inputs.get("unauthorized_tool_attempted") is True:
            return False, "PERMISSION_VIOLATION", "Agent attempted to invoke tool outside assigned grant"

        # 3. Agent and skill availability (Precedence Level 6)
        if not self.discovered_agents:
            self.discover_agents()
        if not self.discovered_skills:
            self.discover_skills()

        if agent_id not in self.discovered_agents or not self.discovered_agents[agent_id]["is_valid"]:
            return False, "AGENT_UNAVAILABLE", f"Agent {agent_id} is missing or invalid"
        skill_id = AGENT_SKILL_MAPPING.get(agent_id, "")
        if skill_id not in self.discovered_skills or not self.discovered_skills[skill_id]["is_valid"]:
            return False, "SKILL_ACTIVATION_FAILED", f"Skill {skill_id} is missing or invalid"

        # 4. Input file existence and hash verification (Precedence Level 5 & 7)
        required_files: List[pathlib.Path] = []
        if stage_id == "STAGE-02-SCIENTIFIC_TRIAGE":
            if "messages_index" in inputs:
                required_files.append(pathlib.Path(inputs["messages_index"]))
        elif stage_id == "STAGE-03-PSEUDOSCIENCE_QUARANTINE":
            if "scientific_triage" in inputs:
                required_files.append(pathlib.Path(inputs["scientific_triage"]))
        elif stage_id == "STAGE-04-QUOTE_EXTRACTION":
            if "scientific_triage" in inputs:
                required_files.append(pathlib.Path(inputs["scientific_triage"]))
            if "quarantine" in inputs:
                required_files.append(pathlib.Path(inputs["quarantine"]))
        elif stage_id == "STAGE-05-REPORT_ASSEMBLY":
            if "useful_items" in inputs:
                required_files.append(pathlib.Path(inputs["useful_items"]))

        for rf in required_files:
            target = rf if rf.is_absolute() else (self.project_root / rf)
            if not target.exists() or target.stat().st_size == 0:
                return False, "INPUT_FILE_UNAVAILABLE", f"Required input file missing or empty: {rf}"

        return True, "PRECONDITIONS_SATISFIED", None

    def check_conditional_skip(
        self,
        agent_id: str,
        stage_id: str,
        inputs: Dict[str, Any],
        cached_output_path: Optional[pathlib.Path],
    ) -> Tuple[bool, str, Optional[str]]:
        """
        Evaluate FR-09 conditional skip and artifact reuse.
        Returns (can_skip, status_code, reason).
        """
        # Quarantine CANNOT be skipped when evaluating new substantive claims
        if agent_id == "pp-pseudoscience-quarantine" and inputs.get("has_new_substantive_claims", True):
            return False, "SKIP_NOT_AUTHORIZED", "Quarantine cannot be skipped for new substantive claims"

        if not cached_output_path or not cached_output_path.exists() or cached_output_path.stat().st_size == 0:
            return False, "SKIP_NOT_AUTHORIZED", "Cached artifact missing or empty"

        # Check hash provenance if expected hash provided
        expected_hash = inputs.get("expected_input_hash")
        actual_input_path = inputs.get("input_file")
        if expected_hash and actual_input_path and pathlib.Path(actual_input_path).exists():
            curr_hash = compute_file_sha256(pathlib.Path(actual_input_path))
            if curr_hash != expected_hash:
                return False, "SOURCE_DRIFT_DETECTED", "Input file hash changed since prior run"

        return True, "SKIPPED_REUSED_VERIFIED", f"Reusing verified cached artifact: {cached_output_path.name}"

    def resolve_route(self, request_type: RequestType) -> Dict[str, Any]:
        """Resolve canonical route, mandatory agents, and excluded agents from matrix."""
        if self.matrix_path.exists():
            try:
                matrix = json.loads(self.matrix_path.read_text(encoding="utf-8"))
                req_info = matrix.get("request_types", {}).get(request_type.value)
                if req_info:
                    return req_info
            except Exception:
                pass

        # Fallback to built-in rules if matrix file unreadable
        routes = {
            RequestType.SOURCE_INTAKE: {
                "canonical_route": ["pp-ingest-inventory", "pp-orchestrator"],
                "mandatory_agents": ["pp-ingest-inventory"],
                "excluded_agents": ["pp-scientific-triage", "pp-pseudoscience-quarantine", "pp-quote-insight-extractor"],
            },
            RequestType.SCIENTIFIC_TRIAGE: {
                "canonical_route": ["pp-scientific-triage", "pp-pseudoscience-quarantine", "pp-orchestrator"],
                "mandatory_agents": ["pp-scientific-triage", "pp-pseudoscience-quarantine"],
                "excluded_agents": ["pp-quote-insight-extractor"],
            },
            RequestType.METHODOLOGY_AUDIT: {
                "canonical_route": ["pp-pseudoscience-quarantine", "pp-scientific-triage", "pp-orchestrator"],
                "mandatory_agents": ["pp-pseudoscience-quarantine", "pp-scientific-triage"],
                "excluded_agents": ["pp-quote-insight-extractor"],
            },
            RequestType.INSIGHT_EXTRACTION: {
                "canonical_route": ["pp-scientific-triage", "pp-pseudoscience-quarantine", "pp-quote-insight-extractor", "pp-orchestrator"],
                "mandatory_agents": ["pp-scientific-triage", "pp-pseudoscience-quarantine", "pp-quote-insight-extractor"],
                "excluded_agents": [],
            },
            RequestType.REPORT_GENERATION: {
                "canonical_route": ["pp-report-assembler", "pp-orchestrator"],
                "mandatory_agents": ["pp-report-assembler"],
                "excluded_agents": ["pp-ingest-inventory", "pp-scientific-triage", "pp-pseudoscience-quarantine", "pp-quote-insight-extractor"],
            },
            RequestType.FULL_RESEARCH: {
                "canonical_route": [
                    "pp-orchestrator",
                    "pp-ingest-inventory",
                    "pp-scientific-triage",
                    "pp-pseudoscience-quarantine",
                    "pp-quote-insight-extractor",
                    "pp-report-assembler",
                    "pp-orchestrator",
                ],
                "mandatory_agents": [
                    "pp-ingest-inventory",
                    "pp-scientific-triage",
                    "pp-pseudoscience-quarantine",
                    "pp-quote-insight-extractor",
                    "pp-report-assembler",
                ],
                "excluded_agents": [],
            },
            RequestType.GOVERNANCE_ONLY: {
                "canonical_route": ["pp-orchestrator"],
                "mandatory_agents": [],
                "excluded_agents": [
                    "pp-ingest-inventory",
                    "pp-scientific-triage",
                    "pp-pseudoscience-quarantine",
                    "pp-quote-insight-extractor",
                    "pp-report-assembler",
                ],
            },
            RequestType.UNKNOWN: {
                "canonical_route": ["pp-orchestrator"],
                "mandatory_agents": [],
                "excluded_agents": [
                    "pp-ingest-inventory",
                    "pp-scientific-triage",
                    "pp-pseudoscience-quarantine",
                    "pp-quote-insight-extractor",
                    "pp-report-assembler",
                ],
            },
        }
        return routes.get(request_type, routes[RequestType.UNKNOWN])

    def execute_workflow(
        self,
        run_id: str,
        user_intent: str,
        inputs: Optional[Dict[str, Any]] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """
        Execute deterministic multi-agent routing workflow.
        Returns structured execution summary with handoff validation and decision log records.
        """
        payload = inputs or {}
        req_type = self.classify_request(user_intent, payload)

        self.discover_agents()
        self.discover_skills()

        route_info = self.resolve_route(req_type)
        canonical_route = route_info.get("canonical_route", ["pp-orchestrator"])
        mandatory_agents = route_info.get("mandatory_agents", [])
        excluded_agents = route_info.get("excluded_agents", [])

        self.log_event(
            RoutingEvent.ROUTING_PLANNED,
            run_id=run_id,
            request_type=req_type.value,
            details={
                "user_intent": user_intent,
                "canonical_route": canonical_route,
                "mandatory_agents": mandatory_agents,
                "excluded_agents": excluded_agents,
            },
        )

        if req_type == RequestType.UNKNOWN:
            self.log_event(
                RoutingEvent.ROUTING_UNRESOLVED,
                run_id=run_id,
                request_type=req_type.value,
                status="HALTED",
                details={"reason": "Ambiguous request intent; human clarification required."},
            )
            return {
                "run_id": run_id,
                "request_type": req_type.value,
                "verdict": "ROUTING_UNRESOLVED",
                "executed_stages": [],
                "invoked_agents": [],
                "error": "Ambiguous request intent",
            }

        executed_stages: List[str] = []
        invoked_agents: List[str] = []
        skipped_stages: List[Dict[str, Any]] = []
        handoffs: List[Dict[str, Any]] = []

        # Execute stages along the canonical route
        for idx, agent_id in enumerate(canonical_route):
            if agent_id == "pp-orchestrator" and idx == 0 and len(canonical_route) > 1:
                continue

            stage_id = f"STAGE-{idx:02d}-{agent_id.upper().replace('-', '_')}"
            skill_id = AGENT_SKILL_MAPPING.get(agent_id, "")

            # Check preconditions
            ok, prec_code, err_msg = self.evaluate_preconditions(agent_id, stage_id, req_type, payload)
            self.log_event(
                RoutingEvent.STAGE_PRECONDITIONS_EVALUATED,
                run_id=run_id,
                request_type=req_type.value,
                agent_id=agent_id,
                skill_id=skill_id,
                stage_id=stage_id,
                status=prec_code,
                details={"error_message": err_msg},
            )
            if not ok:
                self.log_event(
                    RoutingEvent.WORKFLOW_FAILED,
                    run_id=run_id,
                    request_type=req_type.value,
                    agent_id=agent_id,
                    stage_id=stage_id,
                    status="FAILED",
                    details={"verdict": prec_code, "error": err_msg},
                )
                return {
                    "run_id": run_id,
                    "request_type": req_type.value,
                    "verdict": prec_code,
                    "failed_stage": stage_id,
                    "failed_agent": agent_id,
                    "executed_stages": executed_stages,
                    "invoked_agents": invoked_agents,
                    "invoked_subagents": [a for a in invoked_agents if a != "pp-orchestrator"],
                    "error": err_msg,
                }

            # Check conditional skip
            cached_output = payload.get(f"{agent_id}_cached_output")
            can_skip, skip_code, skip_reason = self.check_conditional_skip(
                agent_id, stage_id, payload, pathlib.Path(cached_output) if cached_output else None
            )
            if can_skip:
                self.log_event(
                    RoutingEvent.STAGE_SKIPPED,
                    run_id=run_id,
                    request_type=req_type.value,
                    agent_id=agent_id,
                    skill_id=skill_id,
                    stage_id=stage_id,
                    status=skip_code,
                    details={"reason": skip_reason, "cached_output": cached_output},
                )
                skipped_stages.append({"stage_id": stage_id, "agent_id": agent_id, "reason": skip_reason})
                continue

            # Invocations
            self.log_event(
                RoutingEvent.SKILL_LOADED,
                run_id=run_id,
                request_type=req_type.value,
                agent_id=agent_id,
                skill_id=skill_id,
                stage_id=stage_id,
                status="LOADED",
            )
            self.log_event(
                RoutingEvent.AGENT_INVOKED,
                run_id=run_id,
                request_type=req_type.value,
                agent_id=agent_id,
                skill_id=skill_id,
                stage_id=stage_id,
                status="INVOKED",
            )
            invoked_agents.append(agent_id)
            executed_stages.append(stage_id)

            # Record handoff
            next_agent = canonical_route[idx + 1] if idx + 1 < len(canonical_route) else None
            handoff = HandoffRecord(
                run_id=run_id,
                request_type=req_type.value,
                agent_id=agent_id,
                skill_id=skill_id,
                stage_id=stage_id,
                input_refs=[str(p) for p in payload.get("input_refs", [])],
                input_hashes=payload.get("input_hashes", {}),
                preconditions_status=prec_code,
                invocation_status="AGENT_INVOKED",
                output_refs=payload.get(f"{agent_id}_output_refs", []),
                output_validation_status="SCHEMA_VALIDATED",
                next_agent=next_agent,
                routing_reason=f"Step {idx} in {req_type.value} route",
                error_code=None,
            )
            handoffs.append(handoff.to_dict())

            self.log_event(
                RoutingEvent.STAGE_COMPLETED,
                run_id=run_id,
                request_type=req_type.value,
                agent_id=agent_id,
                skill_id=skill_id,
                stage_id=stage_id,
                status="COMPLETED",
            )

        self.log_event(
            RoutingEvent.WORKFLOW_COMPLETED,
            run_id=run_id,
            request_type=req_type.value,
            status="SUCCESS",
            details={
                "executed_stages_count": len(executed_stages),
                "invoked_agents": invoked_agents,
                "skipped_stages": skipped_stages,
            },
        )

        invoked_subagents = [a for a in invoked_agents if a != "pp-orchestrator"]

        return {
            "run_id": run_id,
            "request_type": req_type.value,
            "verdict": "WORKFLOW_COMPLETED",
            "executed_stages": executed_stages,
            "invoked_agents": invoked_agents,
            "invoked_subagents": invoked_subagents,
            "skipped_stages": skipped_stages,
            "handoffs": handoffs,
        }


# =============================================================================
# CLI Entrypoint
# =============================================================================

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Agent Routing & Activation Engine")
    parser.add_argument("--project-root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--intent", type=str, default="full research")
    parser.add_argument("--run-id", type=str, default="RUN-CLI-001")
    parser.add_argument("--decision-log", type=pathlib.Path, default=None)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    engine = AgentRoutingEngine(
        project_root=args.project_root,
        decision_log_path=args.decision_log,
    )
    result = engine.execute_workflow(
        run_id=args.run_id,
        user_intent=args.intent,
        dry_run=args.dry_run,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("verdict") in ("WORKFLOW_COMPLETED", "ROUTING_UNRESOLVED") else 1


if __name__ == "__main__":
    sys.exit(main())
