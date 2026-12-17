---
name: pp-research-orchestration
description: Deterministic routing, stage dependency management, and multi-agent coordination for scientific research workflows.
---

# `pp-research-orchestration` — Scientific Research Orchestration Skill

## PURPOSE
Provides deterministic routing, DAG execution control, stage dependency enforcement, and intermediate handoff validation for the PsychoPassport Engine multi-agent research team.

## WHEN_TO_USE
- Orchestrating multi-stage scientific research tasks (`FULL_RESEARCH`, `SCIENTIFIC_TRIAGE`, `INSIGHT_EXTRACTION`, etc.).
- Resolving execution routes and determining which subagents to activate or skip.
- Enforcing stage preconditions, schema validity, and hash integrity across intermediate artifacts.
- Verifying aggregate task completion against Definition of Done.

## WHEN_NOT_TO_USE
- Direct single-stage operations where a specialized agent operates independently without dependencies.
- Simple administrative queries that do not alter project state or execute research DAGs.

## REQUIRED_INPUTS
- `request_context`: Structured dictionary or prompt text describing the research objective and target corpus.
- `project_root`: Canonical project path (`<PROJECT_ROOT>`).
- `routing_policy_ref`: Reference to `AGENT_ROUTING_POLICY.md`.
- `activation_matrix_ref`: Reference to `AGENT_SKILL_ACTIVATION_MATRIX.json`.

## PRECONDITIONS
- Verified canonical NTFS project root without reparse points or symlinks.
- Privacy boundary active: zero tracking of private case exports.
- Working tree clean or properly checkpointed under Git policy.
- All target subagents discovered and operational.

## WORKFLOW
1. Parse user intention and classify request into one of 8 canonical `RequestType`s.
2. Verify security and boundary preconditions (`BOUNDARY_PERMITTED`).
3. Construct execution DAG according to `AGENT_ROUTING_POLICY.md` (ROUTE-01 .. ROUTE-08).
4. For each stage in the DAG:
   a. Verify stage preconditions and input hash integrity.
   b. Check conditional skip criteria (FR-09); if valid, log `SKIPPED_REUSED_VERIFIED`.
   c. If executing, activate designated subagent with corresponding Skill.
   d. Validate intermediate handoff output against JSON schema.
   e. Record decision and execution record in `ROUTING_DECISION_LOG.jsonl`.
5. Check aggregate Definition of Done and generate execution summary.

## OUTPUT_CONTRACT
- `ROUTING_DECISION_LOG.jsonl`: Complete audit trail of routing decisions, stage invocations, skips, and validations.
- `STAGE_HANDOFF.json`: Structured handoff descriptor for downstream consumption.
- Status code: `ROUTING_COMPLETED` or `ROUTING_UNRESOLVED`.

## HANDOFF_TO
- `pp-ingest-inventory` (for `SOURCE_INTAKE` or `FULL_RESEARCH`).
- `pp-scientific-triage` (for `SCIENTIFIC_TRIAGE`).
- `pp-pseudoscience-quarantine` (for `METHODOLOGY_AUDIT`).
- `pp-report-assembler` (for `REPORT_GENERATION`).

## FAILURE_BEHAVIOR
- If request classification is ambiguous: halt with `ROUTING_UNRESOLVED`.
- If an agent or skill fails precondition: halt with `PRECONDITION_FAILED` and do not launch dependent stages.
- If an intermediate stage fails: record `STAGE_FAILED` and abort downstream workflow.
- If security violation is detected: immediate emergency stop.

## SECURITY_RESTRICTIONS
- Never traverse outside project root (`<PROJECT_ROOT>`).
- Never stage or commit raw Telegram or private case data to Git.
- Never pass sensitive PII in inter-agent messages.

## SCIENTIFIC_RESTRICTIONS
- Enforce `production_methods_activated = 0` across all research stages.
- Strictly uphold non-clinical invariant `INV-14` (no psychiatric diagnostic claims).
- Reject automatic promotion of candidate items to production.
