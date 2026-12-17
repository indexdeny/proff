---
name: pp-scientific-report-assembly
description: Compile evidence-backed preliminary audit reports and human review queues from validated upstream research artifacts.
---

# `pp-scientific-report-assembly` — Scientific Report Assembly Skill

## PURPOSE
Compiles formal 7-section preliminary scientific audit reports, human review packages (`HUMAN_REVIEW_QUEUE.json`), and synthesis deliverables from validated upstream stage outputs.

## WHEN_TO_USE
- Generating comprehensive research audit reports from completed stage outputs.
- Constructing prioritized queues for human expert evaluation and review.
- Formatting markdown documentation with full provenance citations and data minimization.

## WHEN_NOT_TO_USE
- When mandatory upstream stage outputs are missing, unreadable, or fail validation.
- When upstream security gates or quarantine checks have failed.

## REQUIRED_INPUTS
- `SOURCE_MANIFEST.json`: Source integrity manifest.
- `SCIENTIFIC_TRIAGE.jsonl`: Triage records.
- `PSEUDOSCIENCE_QUARANTINE.json`: Quarantine register.
- `PROPROFILING_USEFUL_ITEMS.json`: Useful items candidate catalog.
- `KNOWLEDGE_INTEGRATION_MATRIX.md`: Engine integration matrix.

## PRECONDITIONS
- All required input artifacts exist, are readable, and pass schema validation.
- Scientific evidence release gate passed: `production_methods_activated = 0`.
- Upstream handoffs validated.

## WORKFLOW
1. Load all required stage outputs and verify consistency of source statistics.
2. Verify that `production_methods_activated = 0` is maintained across all sections.
3. Assemble 7-section preliminary audit report (`PROPROFILING_PRELIMINARY_AUDIT.md`):
   - Section 1: Executive Summary & Source Provenance.
   - Section 2: Zero-Drop Inventory & Media Conservation.
   - Section 3: Peer-Reviewed Literature Reconciliation.
   - Section 4: 5-Class Scientific Triage Breakdown.
   - Section 5: Pseudoscience Quarantine & Methodology Gate.
   - Section 6: Candidate Knowledge Item Catalog (`CANDIDATE_ONLY`).
   - Section 7: PsychoPassport Engine Integration & Human Review Queue.
4. Synthesize prioritized human review package (`HUMAN_REVIEW_QUEUE.json`).
5. Export final report and queue deliverables.

## OUTPUT_CONTRACT
- `PROPROFILING_PRELIMINARY_AUDIT.md`: Complete 7-section preliminary audit report.
- `HUMAN_REVIEW_QUEUE.json`: Machine-readable human review queue.
- Status code: `REPORT_COMPILED`.

## HANDOFF_TO
- `pp-orchestrator`: For final acceptance gate verification and task close-out.

## FAILURE_BEHAVIOR
- If an upstream input artifact is missing or corrupt: abort with `MISSING_UPSTREAM_OUTPUT`.
- If an unverified or speculative scientific claim is detected: reject with `UNSUPPORTED_REPORT_CLAIM`.
- If `production_methods_activated != 0`: halt immediately with security error.

## SECURITY_RESTRICTIONS
- Enforce strict data minimization in human review items: omit raw unneeded message dumps.
- Confined to project root.

## SCIENTIFIC_RESTRICTIONS
- The report assembler MUST NOT invent or synthesize new scientific findings.
- Strictly uphold non-clinical invariant `INV-14`: observational patterns only, zero psychiatric diagnoses.
- Enforce `production_methods_activated = 0`.
