---
name: tg-export-source-intake
description: Offline Telegram Desktop HTML export ingestion, zero-drop inventory, literature crosswalk, and 5-class scientific triage for the PsychoPassport Engine.
---

# `tg-export-source-intake` — Telegram Export Intake & Inventory Skill

## PURPOSE
Provides deterministic, offline source file enumeration, message parsing, media attachment reference tracking, and zero-drop conservation accounting (`parsed_messages + failed_messages == enumerated_messages`) for Telegram Desktop HTML and JSON exports.

## WHEN_TO_USE
- Ingesting a new or modified Telegram Desktop export directory (e.g. `inputs/tg_pub_data/`).
- Enumerating physical files and computing chunked 64KB streaming SHA-256 hashes.
- Parsing Telegram HTML message records and tracking omitted media references.
- Performing zero-drop conservation audit and generating `SOURCE_MANIFEST.json`.

## WHEN_NOT_TO_USE
- An up-to-date, verified source manifest and message index already exist on disk with verified hashes.
- Downstream tasks requiring only report assembly or literature review on existing data.

## REQUIRED_INPUTS
- `source_dir`: Path to the extracted Telegram export folder (containing `messages*.html` or JSON, `files/`, `images/`).
- `source_id`: Unique string slug identifying the export source (e.g. `filatov_alex`).
- `output_dir`: Target directory for inventory and manifest deliverables.
- `task_dir`: Canonical task state directory under `project_state/tasks/`.

## PRECONDITIONS
- Source path is within project root and is a physical directory (not a junction, symlink, or reparse point).
- Source export is covered by an approved task specification and authorized in `SOURCE_SCOPE_AUTHORIZATION.md`.
- Read-only source access: original files are immutable and must not be modified.

## WORKFLOW
1. Preflight authorization: verify directory confinement and absence of reparse points.
2. File inventory: traverse `source_dir` recursively, calculate 64KB chunked streaming SHA-256 digests, and record file metadata in `files_inventory.jsonl`.
3. Message parsing: parse HTML export files with depth-aware container tracking, extract text, timestamp, reply links, and media indicators into `messages_index.jsonl`.
4. Media accounting: map all media references to disk paths; classify unincluded attachments as `MISSING_ATTACHMENT` in `media_references.jsonl`.
5. Reconcile zero-drop identity: verify `parsed + failed == enumerated`.
6. Publish `SOURCE_MANIFEST.json` and generate `SOURCE_COVERAGE_RECONCILIATION.md`.

## OUTPUT_CONTRACT
- `files_inventory.jsonl`: Complete file records with streaming SHA-256.
- `messages_index.jsonl`: Parsed messages with unique identifiers and locators.
- `media_references.jsonl`: Attachment inventory and missing media status.
- `SOURCE_MANIFEST.json`: Cryptographically sealed source manifest.
- Status code: `CONSERVED_ZERO_DROP`.

## HANDOFF_TO
- `pp-scientific-triage`: Receives `messages_index.jsonl` for literature matching and 5-class triage.
- `pp-orchestrator`: Receives manifest and conservation report for stage validation.

## FAILURE_BEHAVIOR
- If source directory does not exist: abort with `SOURCE_UNAVAILABLE`.
- If path traversal (`..`) is detected in media links: sanitize link and record without escaping root.
- If HTML syntax is broken or truncated: apply fault-tolerant parsing and record unparsed segments without crashing.
- If conservation identity is violated: abort with `CONSERVATION_IDENTITY_VIOLATION`.

## SECURITY_RESTRICTIONS
- Raw Telegram export data, audio, video, and personal messages MUST NEVER be staged or committed to Git (`INV-19`).
- Strictly offline execution: 0 network calls, 0 external API requests.
- Confinement within project root (`<PROJECT_ROOT>`).

## SCIENTIFIC_RESTRICTIONS
- Do NOT perform clinical or psychiatric evaluations on parsed text (`INV-14`).
- Maintain candidate status (`CANDIDATE_ONLY`) for all downstream derived items.
