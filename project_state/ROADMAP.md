# PsychoPassport Engine — Project Roadmap v1.0

**Status:** ACTIVE  
**Verified Root:** `<PROJECT_ROOT>` (Verified: EXISTING, not a link/junction)  
**Governance:** PGSM v1.0.0  
**Current Structure Version:** v1.65.0  
**Knowledge-Base Release:** Grok v1.1.0 (`RECONCILED / QUARANTINED / INACTIVE`)  

---

## 1. Scope & Boundaries

The future engine ingests authorized text, audio, video, images, and documents; preserves originals and provenance; transcribes audio/video; extracts attributable observations; audits consistency and communicative patterns; produces evidence-grounded communication reports with unknowns and human review.

It does not diagnose mental illness, infer deceit from face/voice, or classify sensitive personal traits from unconsented data. No third-party upload, GitHub push, or cloud LLM use is authorized by this roadmap.

---

## 2. Phases and Gates

| Phase | Delivery | Technical Task(s) | Status | Exit Gate |
|---|---|---|---|---|
| **PH-01** | Workspace discovery and non-destructive PGSM bootstrap | PROF-TZ-0001 | **COMPLETED** | Exact root verified; existing files preserved; actual tree, state, task log, `.gitignore` and evidence created; no global modifications |
| **PH-02** | Local customization inventory, scoped rules, recovery policy | PROF-TZ-0002 | **COMPLETED** | Full inventory of rules/skills/agents/plugins/MCP/hooks; permissions/dependency assessment; R0 backup/restore verified; workspace rules established |
| **PH-03** | Isolated Git and evidence reconciliation | PROF-TZ-0003, PROF-TZ-0004 | **COMPLETED** | Independent local Git initialized; secrets/PII excluded; native ignore tests pass; R0 baseline & Git evidence reconciled 29/29; remote isolated; PH-04 cleared |
| **PH-04** | Source intake, scientific KB normalization & evidence reconciliation | PROF-TZ-0005, PROF-TZ-0006 | **COMPLETED** | Decoupled 78 legacy IDs to 93 works; purged 42 template metrics and universal experimental control; corrected d01, d06, d11, m06; release gate established (production_methods_activated = 0); offline validator passes 29/29 assertions; PH-05 cleared for ingestion architecture |
| **PH-05** | Multimodal ingestion and normalization architecture | PROF-TZ-0007, PROF-TZ-0008, PROF-TZ-0009, PROF-TZ-0010, PROF-TZ-0011, PROF-TZ-0012 | **COMPLETED** | Telegram Desktop JSON ingestion foundation, schema contract, synthetic fixtures, deterministic normalization, sessionization, Draft-07 verification, acceptance evidence reconciliation, final integrity gate, temporal provenance finalization, and contract regression integrity |
| **PH-06** | Evidence/analysis contracts and targeted pilot | PROF-TZ-0013, PROF-TZ-0014, PROF-TZ-0015 | **COMPLETED** | Observation vs inference separation; claim-to-evidence traceability; predicate semantic integrity; temporal conflict propagation; legacy compatibility; 150 regression tests pass |
| **PH-07** | Report synthesis and human review | PROF-TZ-0016..PROF-TZ-0075 | **IN_PROGRESS** | Schema checks, hypothesis contract, cross-modal provenance, alternative explanations, neutral defensive responses, publication integrity, fault injection, data-minimized review queue, review decision request contract, authorization preconditions, access preflight contract, publication admission validator, security traceability, provenance drift reconciliation, security evidence integrity, Windows path boundary hardening, audit reconciliation, synthetic pilot isolation, persistent write protection, security registry closure, automated acceptance evidence generator, active pilot writer instrumentation, verbatim E24 scenario reconciliation, fail-closed acceptance evidence engine v2.0.0, CLI boundary enforcement, dynamic E24 coverage reconciliation, residual security gaps closure, tempfile AST/runtime confinement guard, nested teardown error propagation, fail-closed filesystem inspection under ADR-0020, Windows junction execution feasibility, E26 negative traceability reconciliation, Human Review security architecture, 6-dimensional scientific methodology intake, adoption of ADR-0021, project-wide tempfile confinement preflight CLI (`tempfile_policy_preflight.py`), resolution of ISSUE-0042, comprehensive call-site inventory, 3-round synthetic mutation proof, regression policy integration, fixture teardown lifecycle management (`tests/fixture_lifecycle.py`), elimination of shared parent deletions (F30-01), elimination of suppressed cleanup errors (F30-02), Acceptance Evidence Engine v2.0.1 method identity integrity enforcement, contradiction rejection (ISSUE-0043 / E26-09), comprehensive residual cleanup risk register (104 reconciled, 40 tracked), documentary errata (E30-17, E30-24), Waves 1–4C fixture cleanup remediation, Wave 4C closure (ISSUE-0044 RESOLVED), Auxiliary Scientific Knowledge Intake (TZ-0039), Six-Agent Scientific Research Team & Routing Activation Policy (TZ-0040 / CR-0040-01), Telegram Deep Corpus Audit & Scientific Knowledge Verification (TZ-0041), Wave 4C Final Fixture Cleanup & Assurance (TZ-0042), Scientific Corpus Evidence Reconciliation & Knowledge Base Release Gate (TZ-0043), Git Checkpoint Recovery, Scientific Evidence Semantics & PH-07 Human Review Package (TZ-0044), Human Review Queue Integrity, Claim Traceability & PH-07 Evidence Readiness (TZ-0045), Typed Review Universe Reconciliation, Semantic Integrity & PH-07 Acceptance Gate (TZ-0046), Independent Semantic Integrity Verification, Provenance Graph Repair & PH-07 Acceptance Hardening (TZ-0047), Canonical Provenance Graph Repair, Referential Integrity Restoration & Fail-Closed Acceptance (TZ-0048), Source Identity Hardening, Opaque Locator Migration & Privacy-Safe Provenance Assurance (TZ-0049), Secure Local Text Analysis MVP, Resolver Authorization Hardening & End-to-End Synthetic Pilot (PROF-TZ-0050), Consented Local Text Pilot Readiness, Generalized Text MVP & Authorization Gate (PROF-TZ-0051), Integrity Reconciliation, Synthetic Human Review Execution & Privacy Gate Hardening (PROF-TZ-0052), Independent Acceptance Repair, Synthetic Review Lifecycle & Audit Integrity (PROF-TZ-0053), Evidence-Grounded Synthetic Report Assembly, Acceptance Integrity Repair & Epistemic Boundaries (PROF-TZ-0054), PH-07 Acceptance Dossier, Privacy Boundary Forensics & Exit Gate Dry-Run (PROF-TZ-0055), Jora Local Pilot Authorization Preflight & Privacy-Safe Intake Architecture (PROF-TZ-0056), Private Data Git Isolation, Push Prevention & Repository Privacy Audit (PROF-TZ-0057), Git Publication Boundary Assurance, Sensitive Metadata Remediation Planning & Hook Reliability (PROF-TZ-0058), Synthetic Human Review Workbench, Evidence Adjudication & PH-07 Exit Reconciliation (PROF-TZ-0059), PH-07 Operator Acceptance, Independent Review Readiness & Evidence Integrity Gate (PROF-TZ-0060), PH-07 E2E Evidence Lineage Assurance, Gate Integration Repair & Owner UAT Handoff (PROF-TZ-0061), Owner UAT Session Isolation, Review Evidence Integrity & PH-07 Human Gate Preparation (PROF-TZ-0062), Jora Real-Data Pilot Authorization Gate, Operational Blocker Controls & Preflight Boundary Lockdown (PROF-TZ-0063), Jora Multimodal Source Authorization, Metadata Inventory Preflight & Format Support Matrix (PROF-TZ-0064), Jora Owner Attestation Closure, Private Attestation Runbook & Real Metadata Gate (PROF-TZ-0065), Jora Post-Run Provenance Reconciliation, Boundary Incident Audit & Telegram HTML Ingestion Adapter (PROF-TZ-0066), Jora Real HTML Pilot Admission, Epistemic Metadata Status & Evidence-Grounded Owner Review (PROF-TZ-0067), PH-07 Admission Gate Integrity, Regression Forensics & Human Review Readiness (PROF-TZ-0068), Secure Human Review Runtime (PROF-TZ-0069), Human Review Trust Boundary Hardening & Synthetic Operational Acceptance (PROF-TZ-0070), PH-07 Operational Acceptance, Security Hardening & Predecessor Audit Verification (PROF-TZ-0071), PH-07 Human Acceptance Execution & Controlled Real-Data Pilot Activation (PROF-TZ-0072), Privacy Lifecycle Assurance & Canonical Blocker Closure Evidence (PROF-TZ-0073), Encrypted Case Storage & Privacy Lifecycle Integration (PROF-TZ-0074), and Canonical Blocker Integrity & Protected Storage Boundary Verification (PROF-TZ-0075 completed: restored canonical BLK-01..BLK-13 definitions forward-only with 0 drift and added semantic consistency guard; audited factual 9-writer protected storage call graph with 0 unguarded reachable writers and 0 plaintext fallbacks; implemented persistent atomic O_CREAT\|O_EXCL nonce ledger, reloaded-key history check, DPAPI metadata persistence, and key rotation; bounded crypto-erasure claims; reconciled PGSM v1.0.0 vs v1.1.0 under DEC-PGSM-01 OWNER_DECISION_REQUIRED; delivered 24/24 E75 tests and 1,602/1,602 full regression tests PASS; real content access strictly DENIED; Phase 7 remains IN_PROGRESS, Phase 8 strictly NOT_STARTED) |
| **PH-08** | End-to-end validation, privacy/security, release | TBD — assign next free Task ID | `NOT_STARTED` | Approved synthetic/consented test set; quality metrics by channel; failure recovery; deletion/retention policy; verified no-leak tests |

---

## 3. Future Physical Folders (Deferred to Respective Phases)

In accordance with minimal scaffolding rules, the following directories are documented in this roadmap and will be instantiated only during their respective implementation phases:
- `pipeline/ingestion/` (PH-05)
- `pipeline/conversion/` (PH-05)
- `pipeline/transcription/` (PH-05)
- `pipeline/analyzers/` (PH-06)
- `pipeline/synthesis/` (PH-07)
- `specifications/schemas/` (PH-05)
- `.agents/skills/` (PH-02 / as needed)
- `.agents/agents/` (PH-02 / as needed)
- `outputs/passports/` (PH-07)
- `tests/unit/` (PH-06)

---

## 4. Decisions Required Before Processing Personal Cases

1. Lawful basis / consent of relevant parties and deployment jurisdiction.
2. Allowed recording/media sources and third-party transfer policy.
3. Retention, deletion, backups, access, and encryption rules.
4. Model/API selection and processing mode (local/cloud).
5. Pilot acceptance metrics and human reviewer role.
