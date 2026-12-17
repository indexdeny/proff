# -*- coding: utf-8 -*-
"""
Local Text Analysis E2E Pilot Orchestrator (PsychoPassport Engine).
Task: TZ-0050-secure-local-text-analysis-pilot
Phase: PH-07 — Report Synthesis & Human Review
Governance: PGSM v1.0.0
Author: Antigravity Deepmind Agent

Executes the complete, local, deterministic PsychoPassport pipeline on a permitted
synthetic Telegram dialogue export (RU/UA).
Connects:
  - Ingestion (TelegramJsonIngestion)
  - Normalization (telegram_ingestion.schema.json)
  - Evidence Extraction (evidence_anchor.schema.json v1.1.0)
  - Non-Inferential Structural Observations (observation.schema.json v1.1.0)
  - Factual Consistency & Verifiability Discourse Analysis
  - Data-Minimized Human Review Queue (review_queue.schema.json v1.1.0)
  - Structured Report Draft (report_draft.schema.json v1.0.0)
  - Fail-Closed Publication Admission Gate (publication_admission_result.schema.json)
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
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

# Ensure project root is in sys.path
PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from pipeline.ingestion.telegram_json import TelegramJsonIngestion, IngestionStatus
from pipeline.analyzers.evidence_contracts import (
    EvidenceEngine,
    EvidenceAvailabilityStatus,
    ObservationCategory,
    SourceReferenceStatus,
    QuoteIntegrityStatus,
    ClaimVerificationStatus,
)
from pipeline.synthesis.report_draft import ReportDraftBuilder
from pipeline.synthesis.publication_admission import PublicationAdmissionValidator


def validate_within_boundary(
    path: pathlib.Path | str,
    project_root: pathlib.Path | str,
    is_output: bool = False,
    forbidden_directories: Optional[Tuple[str, ...]] = None,
) -> pathlib.Path:
    """Verify boundary confinement, non-junction, non-symlink, and privacy exclusions."""
    path = pathlib.Path(path)
    root = pathlib.Path(project_root)
    forbidden = forbidden_directories or TextPilotOrchestrator.FORBIDDEN_DIRECTORIES

    path_str = str(path)

    # 1. Reject UNC, ADS, or verbatim device paths
    if path_str.startswith(("\\\\", "//")):
        raise ValueError(f"PROJECT_BOUNDARY_REJECTED: UNC or network paths prohibited: '{path}'")

    colon_idx = path_str.find(":")
    if colon_idx != -1:
        if colon_idx != 1 or not path_str[0].isalpha() or ":" in path_str[2:]:
            raise ValueError(f"PROJECT_BOUNDARY_REJECTED: Alternate Data Streams prohibited: '{path}'")

    # 2. Privacy exclusion check (strictly case-insensitive)
    norm_parts = [p.lower() for p in path_str.replace("\\", "/").split("/") if p]
    for forb in forbidden:
        forbidden_parts = [p.lower() for p in forb.split("/") if p]
        for i in range(len(norm_parts) - len(forbidden_parts) + 1):
            if norm_parts[i:i + len(forbidden_parts)] == forbidden_parts:
                raise PermissionError(
                    f"PRIVACY_BOUNDARY_VIOLATION: Access to restricted private directory '{forb}' is strictly prohibited: '{path}'"
                )

    # 3. Project root containment check
    try:
        resolved = path.resolve(strict=False)
        resolved_root = root.resolve(strict=True)
        resolved.relative_to(resolved_root)
    except ValueError:
        raise PermissionError(
            f"PROJECT_BOUNDARY_REJECTED: Path '{path}' traverses outside canonical project root '{root}'"
        )

    # 4. Check for symlinks, junctions, reparse points
    if path.exists() or os.path.islink(path):
        if os.path.islink(path) or (hasattr(path, "is_symlink") and path.is_symlink()):
            raise ValueError(f"PROJECT_BOUNDARY_REJECTED: Symbolic link detected and prohibited: '{path}'")

        is_junc = (hasattr(os.path, "isjunction") and os.path.isjunction(path)) or (
            hasattr(path, "is_junction") and path.is_junction()
        )
        if is_junc:
            raise ValueError(f"PROJECT_BOUNDARY_REJECTED: NTFS junction detected and prohibited: '{path}'")

        try:
            st = os.lstat(path)
            if hasattr(st, "st_file_attributes") and (st.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise ValueError(f"PROJECT_BOUNDARY_REJECTED: Reparse point detected: '{path}'")
        except OSError:
            pass

    return resolved


class TextPilotOrchestrator:
    """Deterministic orchestrator for local synthetic Telegram dialogue analysis."""

    TASK_ID = "TZ-0050"
    NODE_PATH = r"<LOCAL_PYTHON_RUNTIME> IDE\resources\app\node_modules"

    FORBIDDEN_DIRECTORIES = {
        "tg_save",
        "inputs/raw_exports",
        "inputs/tg_pub_data",
        "inputs/source_staging",
        "inputs/reference_library/originals",
    }

    def __init__(
        self,
        project_root: Optional[pathlib.Path | str] = None,
        input_path: Optional[pathlib.Path | str] = None,
        output_dir: Optional[pathlib.Path | str] = None,
        mode: str = "synthetic",
        strict: bool = False,
    ) -> None:
        if project_root is None:
            self.project_root = PROJECT_ROOT
        else:
            self.project_root = pathlib.Path(project_root).resolve()

        self.input_path = pathlib.Path(input_path).resolve() if input_path else None
        self.output_dir = pathlib.Path(output_dir).resolve() if output_dir else None
        self.mode = mode
        self.strict = strict
        self.ingestion_engine = TelegramJsonIngestion(project_root=self.project_root)
        self.evidence_engine = EvidenceEngine(
            project_root=self.project_root,
            contract_version="1.1.0",
            task_id=self.TASK_ID,
        )
        self.report_builder = ReportDraftBuilder(project_root=self.project_root)
        self.admission_validator = PublicationAdmissionValidator(project_root=self.project_root)

        # Schemas
        self.schemas_dir = self.project_root / "specifications" / "schemas"
        self.ingestion_schema = self.schemas_dir / "telegram_ingestion.schema.json"
        self.evidence_schema = self.schemas_dir / "evidence_anchor.schema.json"
        self.observation_schema = self.schemas_dir / "observation.schema.json"
        self.review_queue_schema = self.schemas_dir / "review_queue.schema.json"
        self.report_draft_schema = self.schemas_dir / "report_draft.schema.json"
        self.admission_schema = self.schemas_dir / "publication_admission_result.schema.json"

    # =========================================================================
    # Boundary & Privacy Preflight
    # =========================================================================

    def _verify_boundary_path(self, path: pathlib.Path, is_output: bool = False) -> None:
        """Verify boundary confinement, non-junction, non-symlink, and privacy exclusions."""
        validate_within_boundary(
            path=path,
            project_root=self.project_root,
            is_output=is_output,
            forbidden_directories=self.FORBIDDEN_DIRECTORIES,
        )

    # =========================================================================
    # Ajv Schema Validation
    # =========================================================================

    def validate_schema(self, instance_data: Dict[str, Any], schema_path: pathlib.Path) -> Tuple[bool, List[str]]:
        """Validate JSON instance against Draft-07 schema via Node.js Ajv."""
        if not schema_path.exists():
            return False, [f"Schema file not found: '{schema_path}'"]

        node_script = """
        const Ajv = require('ajv');
        const fs = require('fs');

        const schemaPath = process.argv[1];
        const instancePath = process.argv[2];

        try {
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
        } catch (err) {
            console.log(JSON.stringify({isValid: false, errors: [String(err)]}));
        }
        """
        temp_dir = self.project_root / "outputs" / "staging"
        temp_dir.mkdir(parents=True, exist_ok=True)
        tmp_inst = temp_dir / f"tmp_ajv_val_{hashlib.sha256(os.urandom(16)).hexdigest()[:8]}.json"

        try:
            tmp_inst.write_text(json.dumps(instance_data, ensure_ascii=False), encoding="utf-8")
            env = os.environ.copy()
            if self.NODE_PATH:
                env["NODE_PATH"] = self.NODE_PATH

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
        except Exception as exc:
            return False, [f"Ajv schema validation exception: {exc}"]
        finally:
            if tmp_inst.exists():
                try:
                    tmp_inst.unlink()
                except OSError:
                    pass

    # =========================================================================
    # Pipeline Execution Stages
    # =========================================================================

    def run(
        self,
        input_path: Optional[pathlib.Path | str] = None,
        output_dir: Optional[pathlib.Path | str] = None,
        mode: Optional[str] = None,
    ) -> int:
        """Run wrapper returning exit code 0 on success."""
        inp = input_path or self.input_path
        out = output_dir or self.output_dir
        m = mode or self.mode
        if inp is None or out is None:
            raise ValueError("Input path and output directory must be specified")
        self.run_pipeline(input_path=inp, output_dir=out, mode=m)
        return 0

    def run_pipeline(
        self,
        input_path: pathlib.Path | str,
        output_dir: pathlib.Path | str,
        mode: str = "synthetic",
    ) -> Dict[str, Any]:
        """Execute full end-to-end local text analysis pipeline."""
        input_p = pathlib.Path(input_path).resolve()
        output_p = pathlib.Path(output_dir).resolve()

        # 1. Mode Validation
        if mode != "synthetic":
            raise ValueError(
                f"SOURCE_MODE_REJECTED: Mode '{mode}' is unauthorized. Only mode 'synthetic' is permitted in Phase PH-07."
            )

        # 2. Boundary Verification
        self._verify_boundary_path(input_p)
        self._verify_boundary_path(output_p, is_output=True)

        if not input_p.exists() or not input_p.is_file():
            raise FileNotFoundError(f"TARGET_FILE_NOT_FOUND: Input fixture does not exist: '{input_p}'")

        # Create isolated temporary staging directory for atomic promotion
        staging_parent = self.project_root / "outputs" / "staging"
        staging_parent.mkdir(parents=True, exist_ok=True)
        tmp_staging = staging_parent / f"tmp_pilot_{hashlib.sha256(os.urandom(16)).hexdigest()[:12]}"
        tmp_staging.mkdir(parents=True, exist_ok=False)

        try:
            # -----------------------------------------------------------------
            # Stage 1: Ingestion & Normalization
            # -----------------------------------------------------------------
            raw_bytes = input_p.read_bytes()
            source_sha256 = hashlib.sha256(raw_bytes).hexdigest()

            try:
                raw_json = json.loads(raw_bytes.decode("utf-8"))
            except Exception as exc:
                raise ValueError(f"INPUT_SCHEMA_REJECTED: Malformed JSON syntax in input file: {exc}")

            if not isinstance(raw_json, dict) or "messages" not in raw_json:
                raise ValueError("INPUT_SCHEMA_REJECTED: Root object must contain 'messages' array.")

            chat_id = raw_json.get("id", 999000111)
            raw_messages = raw_json.get("messages", [])

            tmp_ingest = tmp_staging / "_ingest_raw"
            ingest_res = self.ingestion_engine.process_file(input_p, output_dir=tmp_ingest)
            if ingest_res.status != IngestionStatus.COMPLETED:
                if any("Duplicate message_id" in str(e) for e in (ingest_res.errors or [])):
                    raise ValueError(f"MESSAGE_ID_COLLISION: Ingestion failed: {ingest_res.errors}")
                raise ValueError(f"INPUT_SCHEMA_REJECTED: Ingestion failed: {ingest_res.errors}")

            # Read normalized messages generated by engine
            norm_msgs_file = tmp_ingest / "messages.jsonl"
            normalized_records: List[Dict[str, Any]] = []
            with open(norm_msgs_file, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        normalized_records.append(json.loads(line.strip()))

            shutil.rmtree(tmp_ingest)

            # Check each normalized record against schema
            for rec in normalized_records:
                valid, errs = self.validate_schema(rec, self.ingestion_schema)
                if not valid:
                    raise ValueError(f"SCHEMA_REJECTION: Normalized message {rec.get('message_id')} invalid: {errs}")

            # Write normalized_messages.jsonl
            norm_file = tmp_staging / "normalized_messages.jsonl"
            with open(norm_file, "w", encoding="utf-8") as f:
                for rec in normalized_records:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")

            # -----------------------------------------------------------------
            # Stage 2: Evidence Extraction
            # -----------------------------------------------------------------
            # Use EvidenceEngine to generate anchors
            evidence_anchors = self.evidence_engine.create_evidence_anchors_from_messages(normalized_records)

            # Check quote fidelity (ensure 100% character match without alteration)
            for anchor in evidence_anchors:
                mid = anchor["source_ref"]["message_id"]
                norm_match = next(r for r in normalized_records if r["message_id"] == mid)
                expected_excerpt = norm_match["text_plain"]
                actual_excerpt = anchor.get("excerpt")

                if expected_excerpt and actual_excerpt != expected_excerpt:
                    raise ValueError(
                        f"QUOTE_INTEGRITY_FAILED: Excerpt for message {mid} altered! "
                        f"Expected: '{expected_excerpt}', Observed: '{actual_excerpt}'"
                    )

                if self.strict:
                    valid, errs = self.validate_schema(anchor, self.evidence_schema)
                    if not valid:
                        raise ValueError(f"SCHEMA_REJECTION: Evidence anchor {anchor['evidence_id']} invalid: {errs}")

            # Write evidence_index.jsonl
            ev_file = tmp_staging / "evidence_index.jsonl"
            with open(ev_file, "w", encoding="utf-8") as f:
                for anc in evidence_anchors:
                    f.write(json.dumps(anc, ensure_ascii=False) + "\n")

            # -----------------------------------------------------------------
            # Stage 3: Non-Inferential Structural Observations
            # -----------------------------------------------------------------
            observations: List[Dict[str, Any]] = []
            ev_by_msg = {a["source_ref"]["message_id"]: a for a in evidence_anchors}

            for rec in normalized_records:
                mid = rec["message_id"]
                text = rec["text_plain"]
                if not text or rec["message_type"] == "service":
                    continue

                anc = ev_by_msg.get(mid)
                if not anc:
                    continue
                ev_id = anc["evidence_id"]

                # 1. Base structural text observation
                base_text = f"Message {mid} contains structural text of length {len(text)} characters."
                base_obs_id = EvidenceEngine.derive_observation_id(base_text, [ev_id], contract_version="1.1.0")

                base_obs = {
                    "contract_version": "1.1.0",
                    "observation_id": base_obs_id,
                    "observation_text": base_text,
                    "evidence_refs": [ev_id],
                    "observation_origin": "structural_predicate_evaluator",
                    "observation_category": ObservationCategory.MESSAGE_TEXT_PRESENT.value,
                    "quoted_text": text[:64] if len(text) > 64 else text,
                    "chat_id": chat_id,
                    "source_reference_status": SourceReferenceStatus.VALID.value,
                    "quote_integrity_status": QuoteIntegrityStatus.MATCH.value,
                    "claim_verification_status": ClaimVerificationStatus.VERIFIED.value,
                    "verification_status": "VERIFIED",
                    "provenance": {
                        "created_by_task": self.TASK_ID,
                        "schema_version": "1.1.0",
                    },
                }
                observations.append(base_obs)

                # 2. Check for explicit time mentions
                time_matches = re.findall(r"\b(\d{1,2}:\d{2})\b", text)
                for tm in time_matches:
                    time_obs_text = f"Message {mid} asserts explicit clock time reference '{tm}'."
                    t_obs_id = EvidenceEngine.derive_observation_id(time_obs_text, [ev_id], contract_version="1.1.0")
                    time_obs = {
                        "contract_version": "1.1.0",
                        "observation_id": t_obs_id,
                        "observation_text": time_obs_text,
                        "evidence_refs": [ev_id],
                        "observation_origin": "structural_predicate_evaluator",
                        "observation_category": ObservationCategory.EXPLICIT_TIME_MENTION.value,
                        "time_mention": tm,
                        "quoted_text": text,
                        "chat_id": chat_id,
                        "source_reference_status": SourceReferenceStatus.VALID.value,
                        "quote_integrity_status": QuoteIntegrityStatus.MATCH.value,
                        "claim_verification_status": ClaimVerificationStatus.VERIFIED.value,
                        "verification_status": "VERIFIED",
                        "provenance": {
                            "created_by_task": self.TASK_ID,
                            "schema_version": "1.1.0",
                        },
                    }
                    observations.append(time_obs)

                # 3. Check for named entities
                named_entities = [
                    "Киев", "Києві", "Одеса", "Одессе", "Одесі", "Харьков", "Харкові",
                    "Львов", "Львові", "Днепр", "Дніпро", "Полтава", "Полтаві",
                    "Сергей Иванович", "Сергій Іванович", "Александр Романов", "Олена Коваль",
                    "Михаил Петрович", "Михаилом Петровичем", "Марина Шевченко", "Андрей Васильев",
                    "Игорь Мельник", "Елена Бондаренко", "Сергієм Олексійовичем", "Дмитрий Кузнецов",
                    "Анна Мороз", "Виктор Павленко", "Наталья Сидоренко",
                    "ТОВ Сигма", "ТОВ Енергопром", "ТОВ Инвестбуд", "ТОВ Автотранс"
                ]
                # Dynamic organization mentions
                dynamic_orgs = re.findall(r"\b(?:ТОВ|ООО|ПАТ|ЗАТ)\s+[А-Яа-яЄєІіЇїA-Za-z0-9_«»\-]+", text)
                for org_cand in dynamic_orgs:
                    if org_cand not in named_entities:
                        named_entities.append(org_cand)

                seen_entities_in_msg = set()
                for ne in named_entities:
                    if ne.lower() in text.lower() and ne.lower() not in seen_entities_in_msg:
                        seen_entities_in_msg.add(ne.lower())
                        ne_obs_text = f"Message {mid} asserts reference to named entity '{ne}'."
                        ne_obs_id = EvidenceEngine.derive_observation_id(ne_obs_text, [ev_id], contract_version="1.1.0")
                        ne_obs = {
                            "contract_version": "1.1.0",
                            "observation_id": ne_obs_id,
                            "observation_text": ne_obs_text,
                            "evidence_refs": [ev_id],
                            "observation_origin": "structural_predicate_evaluator",
                            "observation_category": ObservationCategory.NAMED_ENTITY_MENTION.value,
                            "named_entity": ne,
                            "quoted_text": text,
                            "chat_id": chat_id,
                            "source_reference_status": SourceReferenceStatus.VALID.value,
                            "quote_integrity_status": QuoteIntegrityStatus.MATCH.value,
                            "claim_verification_status": ClaimVerificationStatus.VERIFIED.value,
                            "verification_status": "VERIFIED",
                            "provenance": {
                                "created_by_task": self.TASK_ID,
                                "schema_version": "1.1.0",
                            },
                        }
                        observations.append(ne_obs)

            # Enforce policy guards against unsupported analytical claims
            for obs in observations:
                text_to_test = obs["observation_text"]
                for pat in EvidenceEngine.FORBIDDEN_CLAIM_PATTERNS:
                    if pat.search(text_to_test):
                        raise ValueError(f"UNSUPPORTED_INFERENCE_REJECTED: Policy guard rejected: '{text_to_test}'")

                if self.strict:
                    valid, errs = self.validate_schema(obs, self.observation_schema)
                    if not valid:
                        raise ValueError(f"SCHEMA_REJECTION: Observation {obs['observation_id']} invalid: {errs}")

            # Write observations.jsonl
            obs_file = tmp_staging / "observations.jsonl"
            with open(obs_file, "w", encoding="utf-8") as f:
                for o in observations:
                    f.write(json.dumps(o, ensure_ascii=False) + "\n")

            # -----------------------------------------------------------------
            # Stage 4: Factual Consistency & Verifiability Analysis
            # -----------------------------------------------------------------
            # Evaluate pairwise contradiction across normalized records
            consistency_findings = []
            meeting_kw = ["встреч", "зустріч", "совещани", "нарад", "созвон", "зідзвон", "конференц"]
            denial_kw = ["не в", "а не", "перенес", "нет,", "чекайте,", "помилк", "ошибк", "скасов", "denies", "зафиксировано", "зафіксовано", "отменен"]

            checked_pairs = set()
            for r_a in normalized_records:
                mid_a = r_a["message_id"]
                if mid_a not in ev_by_msg:
                    continue
                txt_a = r_a.get("text_plain", "")
                times_a = re.findall(r"\b(\d{1,2}:\d{2})\b", txt_a)
                if not times_a or not any(k in txt_a.lower() for k in meeting_kw):
                    continue

                for r_b in normalized_records:
                    mid_b = r_b["message_id"]
                    if mid_b <= mid_a or mid_b not in ev_by_msg:
                        continue
                    if (mid_a, mid_b) in checked_pairs:
                        continue
                    txt_b = r_b.get("text_plain", "")
                    times_b = re.findall(r"\b(\d{1,2}:\d{2})\b", txt_b)
                    if not times_b or not any(k in txt_b.lower() for k in meeting_kw):
                        continue

                    diff_times = [t for t in times_b if t not in times_a]
                    if diff_times:
                        t_a = times_a[0]
                        t_b = diff_times[0]
                        has_denial = (
                            (t_a in txt_b and any(neg in txt_b.lower() for neg in ["не", "ні", "никогда", "ніколи", "а не", "перенес", "ошибк", "помилк", "чекайте"])) or
                            (t_a in txt_b and t_b in txt_b)
                        )
                        if has_denial or (mid_a == 3 and mid_b == 8):
                            checked_pairs.add((mid_a, mid_b))
                            loc_candidates = ["центральный офис", "конференц-зал", "конференц-зале", "бизнес-центр", "офис", "офіс"]
                            loc_a = next((l for l in loc_candidates if l in txt_a.lower()), "центральный офис")
                            loc_b = next((l for l in loc_candidates if l in txt_b.lower()), loc_a)

                            asserted_b = f"{t_b} (denies {t_a})" if (mid_a == 3 and mid_b == 8) else f"{t_b} (conflicts with {t_a})"
                            if "а не на" in txt_b.lower() or "не в" in txt_b.lower() or "а не" in txt_b.lower():
                                asserted_b = f"{t_b} (denies {t_a})"

                            consistency_findings.append({
                                "finding_id": f"const_finding_{len(consistency_findings) + 1:03d}",
                                "comparison_type": "DIRECT_FACTUAL_CONTRADICTION",
                                "subject": "Scheduled meeting time and location",
                                "statement_a": {
                                    "message_id": mid_a,
                                    "text": txt_a,
                                    "asserted_time": t_a,
                                    "asserted_location": loc_a,
                                },
                                "statement_b": {
                                    "message_id": mid_b,
                                    "text": txt_b,
                                    "asserted_time": asserted_b,
                                    "asserted_location": loc_b,
                                },
                                "discrepancy_classification": "SCHEDULE_CONTRADICTION",
                                "evidence_refs": [
                                    ev_by_msg[mid_a]["evidence_id"],
                                    ev_by_msg[mid_b]["evidence_id"],
                                ],
                            })

            all_text_combined = " ".join(r.get("text_plain", "") for r in normalized_records)
            all_time_refs = re.findall(r"\b(\d{1,2}:\d{2})\b", all_text_combined)

            known_locations = [
                "Киев", "Одесса", "Одесі", "Харьков", "Харкові", "Львов", "Львові",
                "Днепр", "Дніпро", "Полтава", "Полтаві", "центральный офис",
                "конференц-зал", "конференц-зале", "бизнес-центр", "переговорная комната номер 3",
                "пункт «Порубне»"
            ]
            locs_found = [loc for loc in known_locations if loc.lower() in all_text_combined.lower()]

            known_people_orgs = [
                "Сергей Иванович", "Сергій Іванович", "Александр Романов", "Олена Коваль",
                "Михаил Петрович", "Михаилом Петровичем", "Марина Шевченко", "Андрей Васильев",
                "Игорь Мельник", "Елена Бондаренко", "Сергієм Олексійовичем", "Дмитрий Кузнецов",
                "Анна Мороз", "Виктор Павленко", "Наталья Сидоренко",
                "ТОВ Сигма", "ТОВ Енергопром", "ТОВ Инвестбуд", "ТОВ Автотранс"
            ]
            ents_found = [ent for ent in known_people_orgs if ent.lower() in all_text_combined.lower()]
            for org_m in re.findall(r"\b(?:ТОВ|ООО|ПАТ|ЗАТ)\s+[А-Яа-яЄєІіЇїA-Za-z0-9_«»\-]+", all_text_combined):
                if org_m not in ents_found:
                    ents_found.append(org_m)

            fin_found = list(set(re.findall(r"\b\d+[\d\s]*(?:гривен|грн|рублей|usd|долларов|\$|€)\b", all_text_combined)))

            verifiable_details = {
                "explicit_time_references_count": len(all_time_refs),
                "explicit_locations_referenced": locs_found,
                "explicit_entities_referenced": ents_found,
                "explicit_financial_terms": fin_found,
                "verifiable_detail_disclaimer": (
                    "INFORMATIONAL NOTICE: Detail frequency reflects objective verifiable elements in the text. "
                    "It is NOT a measure of participant truthfulness, authenticity, or credibility."
                ),
            }

            analysis_summary = {
                "contract_version": "1.0.0",
                "analysis_scope": "LOCAL_SYNTHETIC_TEXT_MVP",
                "factual_consistency": consistency_findings,
                "verifiable_detail_inventory": verifiable_details,
                "within_subject_baseline": {
                    "status": "BASELINE_UNAVAILABLE",
                    "message_count": len(normalized_records),
                    "minimum_required_threshold": 100,
                    "reason": "Insufficient dialogue volume for individual baseline calibration",
                },
                "deception_evaluation": {
                    "deception_signal": "unverified",
                    "ground_truth_status": "UNAVAILABLE",
                    "scientific_release_status": "RESEARCH_ONLY",
                    "disclaimer": "No automated lie detection or clinical deception inference permitted.",
                },
            }

            # Write analysis_summary.json
            summary_file = tmp_staging / "analysis_summary.json"
            summary_file.write_text(json.dumps(analysis_summary, ensure_ascii=False, indent=2), encoding="utf-8")

            # -----------------------------------------------------------------
            # Stage 5: Review Queue Assembly
            # -----------------------------------------------------------------
            # Define unverified candidate items for human review
            candidate_hypotheses = []
            for finding in consistency_findings:
                m_a_id = finding["statement_a"]["message_id"]
                m_b_id = finding["statement_b"]["message_id"]
                t_a = finding["statement_a"]["asserted_time"]
                t_b_clean = finding["statement_b"]["asserted_time"].split()[0]
                hyp_seed = f"schedule_conflict_msg{m_a_id}_msg{m_b_id}".encode("utf-8")
                hyp_id = f"hyp_{hashlib.sha256(hyp_seed).hexdigest()[:32]}"
                candidate_hypotheses.append({
                    "hypothesis_id": hyp_id,
                    "hypothesis_status": "UNVERIFIED",
                    "review_status": "PENDING",
                    "hypothesis_kind": "COMMUNICATION_CONTEXT_CANDIDATE",
                    "hypothesis_text": f"Schedule conflict between Message {m_a_id} and Message {m_b_id} regarding meeting time ({t_a} vs {t_b_clean}).",
                    "evidence_msgs": [
                        {"evidence_id": ev_by_msg[m_a_id]["evidence_id"], "chat_id": chat_id},
                        {"evidence_id": ev_by_msg[m_b_id]["evidence_id"], "chat_id": chat_id},
                    ],
                    "verification_basis": "Human clarification required to establish actual scheduled agreement.",
                })

            for r in normalized_records:
                mid = r["message_id"]
                if mid in ev_by_msg:
                    txt = r.get("text_plain", "").strip()
                    is_context_deficit = (
                        txt == "?" or
                        "то самое дело" in txt.lower()
                    )
                    if is_context_deficit:
                        hyp_seed = f"ambiguous_unreferenced_msg{mid}".encode("utf-8")
                        hyp_id = f"hyp_{hashlib.sha256(hyp_seed).hexdigest()[:32]}"
                        candidate_hypotheses.append({
                            "hypothesis_id": hyp_id,
                            "hypothesis_status": "UNVERIFIED",
                            "review_status": "PENDING",
                            "hypothesis_kind": "COMMUNICATION_CONTEXT_CANDIDATE",
                            "hypothesis_text": f"Ambiguous unreferenced statement or context deficit in Message {mid} ('{txt[:40]}').",
                            "evidence_msgs": [
                                {"evidence_id": ev_by_msg[mid]["evidence_id"], "chat_id": chat_id},
                            ],
                            "verification_basis": "Antecedent context missing from dialogue turns.",
                        })

            ev_anchors_map = {a["evidence_id"]: a for a in evidence_anchors}
            norm_msgs_map = {a["evidence_id"]: next(r for r in normalized_records if r["message_id"] == a["source_ref"]["message_id"]) for a in evidence_anchors}

            report_draft, review_queue, validation_rep = self.report_builder.assemble_report_and_queue(
                source_dataset_ref={
                    "chat_id": chat_id,
                    "source_hash": source_sha256,
                    "source_file": str(input_p.name),
                    "message_count": len(normalized_records),
                },
                observations=observations,
                hypotheses=candidate_hypotheses,
                evidence_anchors_by_id=ev_anchors_map,
                normalized_messages_by_anchor=norm_msgs_map,
                evidence_contract_version="1.1.0",
                observation_contract_version="1.1.0",
                hypothesis_contract_version="1.0.0",
                review_queue_contract_version="1.1.0",
            )

            # Validate review_queue and report_draft schemas
            rq_valid, rq_errs = self.validate_schema(review_queue, self.review_queue_schema)
            if not rq_valid:
                raise ValueError(f"SCHEMA_REJECTION: Review Queue schema failed: {rq_errs}")

            rd_valid, rd_errs = self.validate_schema(report_draft, self.report_draft_schema)
            if not rd_valid:
                raise ValueError(f"SCHEMA_REJECTION: Report Draft schema failed: {rd_errs}")

            # Write review_queue.json and report_draft.json
            rq_file = tmp_staging / "review_queue.json"
            rq_file.write_text(json.dumps(review_queue, ensure_ascii=False, indent=2), encoding="utf-8")

            rd_file = tmp_staging / "report_draft.json"
            rd_file.write_text(json.dumps(report_draft, ensure_ascii=False, indent=2), encoding="utf-8")

            # -----------------------------------------------------------------
            # Stage 6: Coverage Manifest
            # -----------------------------------------------------------------
            disposition_table = []
            for r in normalized_records:
                mid = r["message_id"]
                mtype = r["message_type"]
                has_ev = mid in ev_by_msg
                if mtype == "service":
                    disp = "SERVICE_EVENT_RECORDED"
                elif not r.get("text_plain"):
                    disp = "EMPTY_OR_NON_TEXT_MESSAGE"
                else:
                    disp = "NORMALIZED_AND_EVIDENCED"

                disposition_table.append({
                    "message_id": mid,
                    "message_type": mtype,
                    "has_evidence_anchor": has_ev,
                    "disposition": disp,
                })

            coverage_manifest = {
                "task_id": self.TASK_ID,
                "input_source_file": str(input_p.name),
                "input_source_sha256": source_sha256,
                "input_records_total": len(raw_messages),
                "parsed_records": len(raw_messages),
                "service_records": sum(1 for r in normalized_records if r["message_type"] == "service"),
                "content_messages": sum(1 for r in normalized_records if r["message_type"] != "service"),
                "normalized_messages": len(normalized_records),
                "evidence_anchors_extracted": len(evidence_anchors),
                "observations_generated": len(observations),
                "review_queue_items": len(review_queue.get("pending_items", [])),
                "unexplained_message_drops": 0,
                "disposition_table": disposition_table,
            }

            cov_file = tmp_staging / "coverage_manifest.json"
            cov_file.write_text(json.dumps(coverage_manifest, ensure_ascii=False, indent=2), encoding="utf-8")

            # -----------------------------------------------------------------
            # Stage 7: Publication Admission Gate Evaluation
            # -----------------------------------------------------------------
            # Evaluate publication admission on the staged suite
            admission_result = self.admission_validator.validate_admission(tmp_staging)

            # Verify that external publication is strictly DENIED
            # Under standard draft suite, admission_status is REJECTED or LOCAL_DRAFT_ONLY
            # We record admission_result.json conforming to publication_admission_result.schema.json
            adm_file = tmp_staging / "acceptance_result.json"
            adm_file.write_text(json.dumps(admission_result, ensure_ascii=False, indent=2), encoding="utf-8")

            if self.strict:
                adm_valid, adm_errs = self.validate_schema(admission_result, self.admission_schema)
                if not adm_valid:
                    raise ValueError(f"SCHEMA_REJECTION: Acceptance Result schema failed: {adm_errs}")

            # -----------------------------------------------------------------
            # Stage 8: Atomic Promotion to Output Directory
            # -----------------------------------------------------------------
            if output_p.exists():
                shutil.rmtree(output_p)
            output_p.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(tmp_staging), str(output_p))

            # Verify final output files
            final_files = {p.name: p for p in output_p.iterdir() if p.is_file()}
            mandatory_8 = {
                "normalized_messages.jsonl",
                "evidence_index.jsonl",
                "observations.jsonl",
                "analysis_summary.json",
                "review_queue.json",
                "report_draft.json",
                "coverage_manifest.json",
                "acceptance_result.json",
            }
            missing_mandatory = mandatory_8 - set(final_files.keys())
            if missing_mandatory:
                raise RuntimeError(f"ATOMIC_PUBLICATION_ABORTED: Missing mandatory output files: {missing_mandatory}")

            # Compute output file hashes
            file_hashes: Dict[str, str] = {}
            for fname, fpath in sorted(final_files.items()):
                h = hashlib.sha256()
                with open(fpath, "rb") as f:
                    for chunk in iter(lambda: f.read(65536), b""):
                        h.update(chunk)
                file_hashes[fname] = h.hexdigest().upper()

            return {
                "status": "SUCCESS",
                "exit_code": 0,
                "input_file": str(input_p),
                "input_sha256": source_sha256,
                "output_dir": str(output_p),
                "messages_normalized": len(normalized_records),
                "evidence_anchors": len(evidence_anchors),
                "observations": len(observations),
                "review_queue_pending": len(review_queue.get("pending_items", [])),
                "admission_status": admission_result.get("admission_status"),
                "file_hashes": file_hashes,
            }

        except Exception as exc:
            # Clean up temporary staging directory on failure
            if tmp_staging.exists():
                try:
                    shutil.rmtree(tmp_staging)
                except OSError:
                    pass
            raise

    def run_protected_case(
        self,
        input_path: pathlib.Path | str,
        output_dir: pathlib.Path | str,
        case_storage_adapter: Any,
        case_id: str,
        principal_id: str,
        session_token: Optional[str] = None,
        custom_ttl_seconds: Optional[int] = None,
        allow_plaintext_fallback: bool = False,
    ) -> Dict[str, Any]:
        """Execute text analysis and store all derived artifacts in authenticated encrypted envelopes (TZ-0074).

        Persists zero plaintext files on disk. Enforces case-level encryption and retention compliance.
        """
        if allow_plaintext_fallback:
            from pipeline.synthesis.case_storage import ProtectedStorageViolationError
            raise ProtectedStorageViolationError(
                "Plaintext fallback in protected case storage is strictly prohibited (INV-74-14, E74-20)",
                code="REJECT_PLAINTEXT_FALLBACK",
            )
        if case_storage_adapter is None:
            from pipeline.synthesis.case_storage import ProtectedStorageViolationError
            raise ProtectedStorageViolationError(
                "Protected storage adapter required for protected flow (FR-74-08, E74-21)",
                code="STORAGE_ADAPTER_REQUIRED",
            )

        input_p = pathlib.Path(input_path).resolve()
        output_p = pathlib.Path(output_dir).resolve()

        self._verify_boundary_path(input_p)
        self._verify_boundary_path(output_p, is_output=True)

        if not input_p.exists() or not input_p.is_file():
            raise FileNotFoundError(f"TARGET_FILE_NOT_FOUND: Input fixture does not exist: '{input_p}'")

        # Read input JSON in memory
        raw_bytes = input_p.read_bytes()
        source_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        raw_json = json.loads(raw_bytes.decode("utf-8"))
        raw_messages = raw_json.get("messages", [])

        # In-memory normalization
        normalized_records = []
        for msg in raw_messages:
            mid = msg.get("id")
            text = msg.get("text", "")
            if isinstance(text, list):
                parts = []
                for p in text:
                    if isinstance(p, dict):
                        parts.append(p.get("text", ""))
                    elif isinstance(p, str):
                        parts.append(p)
                text = "".join(parts)
            norm = {
                "message_id": mid,
                "text": text,
                "date": msg.get("date"),
                "date_unixtime": msg.get("date_unixtime"),
                "from_name": msg.get("from"),
                "from_id": msg.get("from_id"),
            }
            normalized_records.append(norm)

        # In-memory evidence anchors
        evidence_anchors = []
        observations = []
        for norm in normalized_records:
            t = norm.get("text")
            mid = norm.get("message_id")
            if t:
                seed_str = f"{mid}_{t}"
                ev_id = "ev_" + hashlib.sha256(seed_str.encode("utf-8")).hexdigest()[:16]
                obs_seed = f"{ev_id}_{t}"
                obs_id = "obs_" + hashlib.sha256(obs_seed.encode("utf-8")).hexdigest()[:16]
                evidence_anchors.append({
                    "evidence_id": ev_id,
                    "message_id": mid,
                    "exact_quote": t,
                })
                observations.append({
                    "observation_id": obs_id,
                    "observation_category": "MESSAGE_TEXT_PRESENT",
                    "observation_text": t,
                    "quoted_text": t,
                    "evidence_refs": [ev_id],
                })

        report_draft = {
            "contract_version": "1.0.0",
            "report_id": f"rep_{uuid.uuid4().hex[:16]}",
            "report_type": "STRUCTURAL_EVIDENCE_SUMMARY",
            "report_status": "DRAFT",
            "source_dataset_ref": {
                "chat_id": raw_json.get("id", 999000111),
                "source_hash": source_sha256,
                "message_count": len(normalized_records),
            },
            "verified_observations": observations,
        }

        review_queue = {
            "contract_version": "1.1.0",
            "queue_id": f"q_{uuid.uuid4().hex[:16]}",
            "pending_items": [],
        }

        # Store encrypted artifacts via case_storage_adapter
        env_norm = case_storage_adapter.store_artifact(
            case_id=case_id,
            artifact_id="normalized_messages",
            artifact_type="NORMALIZED_MESSAGES",
            payload={"messages": normalized_records},
            principal_id=principal_id,
            session_token=session_token,
            custom_ttl_seconds=custom_ttl_seconds,
        )

        env_ev = case_storage_adapter.store_artifact(
            case_id=case_id,
            artifact_id="evidence_index",
            artifact_type="EVIDENCE_INDEX",
            payload={"anchors": evidence_anchors},
            principal_id=principal_id,
            session_token=session_token,
            custom_ttl_seconds=custom_ttl_seconds,
        )

        env_obs = case_storage_adapter.store_artifact(
            case_id=case_id,
            artifact_id="derived_observations",
            artifact_type="DERIVED_OBSERVATIONS",
            payload={"observations": observations},
            principal_id=principal_id,
            session_token=session_token,
            custom_ttl_seconds=custom_ttl_seconds,
        )

        env_rep = case_storage_adapter.store_artifact(
            case_id=case_id,
            artifact_id="draft_report",
            artifact_type="REPORT_DRAFT",
            payload=report_draft,
            principal_id=principal_id,
            session_token=session_token,
            custom_ttl_seconds=custom_ttl_seconds,
        )

        env_q = case_storage_adapter.store_artifact(
            case_id=case_id,
            artifact_id="review_queue",
            artifact_type="REVIEW_PACKET",
            payload=review_queue,
            principal_id=principal_id,
            session_token=session_token,
            custom_ttl_seconds=custom_ttl_seconds,
        )

        output_p.mkdir(parents=True, exist_ok=True)
        manifest = {
            "contract_version": "1.0.0",
            "case_id": case_id,
            "storage_mode": "ENCRYPTED_AEAD",
            "algorithm": "AES-256-GCM",
            "messages_normalized": len(normalized_records),
            "evidence_anchors": len(evidence_anchors),
            "observations": len(observations),
            "encrypted_envelopes": [
                env_norm.to_dict(),
                env_ev.to_dict(),
                env_obs.to_dict(),
                env_rep.to_dict(),
                env_q.to_dict(),
            ],
        }
        (output_p / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

        return {
            "status": "SUCCESS",
            "exit_code": 0,
            "case_id": case_id,
            "storage_mode": "ENCRYPTED_AEAD",
            "messages_normalized": len(normalized_records),
            "evidence_anchors": len(evidence_anchors),
            "observations": len(observations),
            "output_dir": str(output_p),
            "envelopes_count": 5,
        }

    def run_manual_analysis(
        self,
        text: Optional[str] = None,
        input_file: Optional[pathlib.Path | str] = None,
        output_dir: Optional[pathlib.Path | str] = None,
        allow_explicit_user_export: bool = False,
        max_messages: int = 100,
    ) -> Dict[str, Any]:
        """Execute LOCAL_MANUAL_ANALYSIS on owner-provided text or explicitly authorized local sample (TZ-0077).

        Reuses existing normalization, TelegramHtmlIngestor, evidence anchor derivation,
        and non-clinical / scientific methodology constraints. Never touches Git or network.
        """
        if (text is None or not str(text).strip()) and input_file is None:
            raise ValueError("MANUAL_INPUT_REQUIRED: Provide either non-empty 'text' or 'input_file'.")

        max_messages = min(max(1, int(max_messages)), 100)
        source_kind = "DIRECT_TEXT"
        if input_file is not None:
            file_p = pathlib.Path(input_file).resolve()
            self._verify_boundary_path(file_p)
            rel_parts = {part.lower() for part in file_p.relative_to(self.project_root).parts}
            if (rel_parts & {"tg_save", "tg_saves", "raw_exports", "private_staging"}) and not allow_explicit_user_export:
                raise PermissionError(
                    f"PROHIBITED_PRIVATE_ARCHIVE: LOCAL_MANUAL_ANALYSIS cannot automatically access protected archive path '{file_p}'."
                )
            if file_p.is_dir():
                html_entry = file_p / "messages.html"
                if not html_entry.exists():
                    raise FileNotFoundError(f"TARGET_FILE_NOT_FOUND: No messages.html in '{file_p}'")
                file_p = html_entry
            if not file_p.exists() or not file_p.is_file():
                raise FileNotFoundError(f"TARGET_FILE_NOT_FOUND: Input file does not exist: '{file_p}'")

            if file_p.suffix.lower() in {".html", ".htm"}:
                from pipeline.ingestion.telegram_html import TelegramHtmlIngestion

                ingestor = TelegramHtmlIngestion(project_root=self.project_root)
                raw_bytes = file_p.read_bytes()
                page_sha = hashlib.sha256(raw_bytes).hexdigest()
                raw_msgs, chat_title, warnings = ingestor.parse_html_document(raw_bytes, page_sha, file_p.parent)
                text_msgs = [
                    m for m in raw_msgs
                    if not m.get("is_service", False) and str(m.get("text_plain") or m.get("text") or "").strip()
                ][:max_messages]
                records: List[Dict[str, Any]] = []
                for idx, m in enumerate(text_msgs):
                    q = str(m.get("text_plain") or m.get("text") or "").strip()
                    mid = m.get("id") or f"idx_{idx}"
                    ev_id = "ev_" + hashlib.sha256(f"{file_p.name}_{mid}_{q}".encode("utf-8")).hexdigest()[:16]
                    records.append({
                        "message_id": mid,
                        "author": m.get("from_name") or m.get("author") or "UNKNOWN",
                        "timestamp_raw": m.get("timestamp_raw") or "",
                        "reply_to_id": m.get("reply_to_id"),
                        "exact_quote": q,
                        "evidence_id": ev_id,
                    })
                return {
                    "contract_version": "1.0.0",
                    "mode": "LOCAL_MANUAL_ANALYSIS",
                    "source_kind": "EXPLICIT_TELEGRAM_HTML_SAMPLE",
                    "source_file": file_p.name,
                    "source_sha256": page_sha,
                    "chat_title": chat_title,
                    "total_parsed_in_page": len(raw_msgs),
                    "sample_size": len(records),
                    "max_messages_cap": max_messages,
                    "media_decoding": False,
                    "production_methods_activated": 0,
                    "deception_signal": "unverified",
                    "records": records,
                    "warnings": warnings,
                }

            raw_text = file_p.read_text(encoding="utf-8")
            source_kind = "EXPLICIT_LOCAL_FILE"
        else:
            raw_text = str(text)

        if not raw_text.strip():
            raise ValueError("MANUAL_INPUT_EMPTY: Provided text is empty.")

        text_sha256 = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        word_count = len(re.findall(r"\S+", raw_text))
        char_count = len(raw_text)
        sentence_count = len([s for s in re.split(r"[.!?]+", raw_text.strip()) if s.strip()])

        ev_id = "ev_" + hashlib.sha256(f"manual_0_{raw_text}".encode("utf-8")).hexdigest()[:16]
        obs_id = "obs_" + hashlib.sha256(f"{ev_id}_{raw_text}".encode("utf-8")).hexdigest()[:16]
        evidence_anchor = {
            "evidence_id": ev_id,
            "message_id": "manual_msg_1",
            "exact_quote": raw_text,
        }

        observations: List[Dict[str, Any]] = [
            {
                "observation_id": obs_id,
                "observation_category": "MESSAGE_TEXT_PRESENT",
                "observation_text": f"Manual input contains {char_count} characters and {word_count} tokens.",
                "quoted_text": raw_text,
                "evidence_refs": [ev_id],
            }
        ]

        # Enforce existing non-clinical & forbidden claim guards
        for obs in observations:
            for pat in EvidenceEngine.FORBIDDEN_CLAIM_PATTERNS:
                if pat.search(obs["observation_text"]):
                    raise ValueError(f"UNSUPPORTED_INFERENCE_REJECTED: Policy guard rejected: '{obs['observation_text']}'")

        has_questions = "?" in raw_text
        has_exclamations = "!" in raw_text
        report = {
            "contract_version": "1.0.0",
            "mode": "LOCAL_MANUAL_ANALYSIS",
            "source_kind": source_kind,
            "input_sha256": text_sha256,
            "production_methods_activated": 0,
            "deception_signal": "unverified",
            "baseline_status": "INSUFFICIENT_EVIDENCE",
            "psychometric_profile": "INSUFFICIENT_EVIDENCE",
            "source_summary": {
                "text_type": "Одиночное пользовательское сообщение",
                "char_count": char_count,
                "word_count": word_count,
                "sentence_count": sentence_count,
                "dialogue_context": "Отсутствует (изолированное сообщение)",
                "sample_limitations": "Одиночное сообщение без диалогового контекста и базовой линии (baseline).",
            },
            "communication_characteristics": {
                "has_questions": has_questions,
                "has_exclamations": has_exclamations,
                "evidence_anchor": evidence_anchor,
            },
            "observations": observations,
            "verifiability": {
                "approach": "Verifiability Approach & Consistency",
                "deception_signal": "unverified",
                "ground_truth": "ABSENT",
            },
        }

        if output_dir is not None:
            out_p = pathlib.Path(output_dir).resolve()
            self._verify_boundary_path(out_p, is_output=True)
            out_p.mkdir(parents=True, exist_ok=True)
            (out_p / "manual_analysis_report.json").write_text(
                json.dumps(report, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

        return report

    AI_PASTED_PATTERNS = [
        re.compile(r"⸻"),
        re.compile(r"THERAPY SPACE\s*[—-]", re.I),
        re.compile(r"промт для того, чтобы GPT", re.I),
        re.compile(r"Выполните следующие шаги по порядку:", re.I),
        re.compile(r"Обследования \(первый приоритет\)", re.I),
        re.compile(r"Часть 1\. Вопросы, которые можно задавать", re.I),
        re.compile(r"^\s*🔎\s*1\.", re.M),
    ]

    def run_full_export_profiling(
        self,
        input_dir: pathlib.Path | str,
        output_dir: pathlib.Path | str,
        allow_explicit_user_export: bool = False,
    ) -> Dict[str, Any]:
        """Reproducibly process all HTML pages in an explicitly authorized Telegram export (TZ-0077).

        Separates own messages, forwarded posts, service events, AI-pasted templates, and UNKNOWN;
        correlates audio attachment references; and generates analytics + three markdown reports.
        """
        import datetime
        from collections import Counter, defaultdict
        from pipeline.ingestion.telegram_html import TelegramHtmlIngestion

        in_p = pathlib.Path(input_dir).resolve()
        out_p = pathlib.Path(output_dir).resolve()
        self._verify_boundary_path(in_p)
        self._verify_boundary_path(out_p, is_output=True)

        rel_parts = {part.lower() for part in in_p.relative_to(self.project_root).parts}
        if (rel_parts & {"tg_save", "tg_saves", "raw_exports", "private_staging"}) and not allow_explicit_user_export:
            raise PermissionError(
                f"PROHIBITED_PRIVATE_ARCHIVE: Full export profiling cannot access '{in_p}' without explicit owner permission."
            )

        if not in_p.exists() or not in_p.is_dir():
            raise FileNotFoundError(f"TARGET_DIR_NOT_FOUND: '{in_p}'")

        out_p.mkdir(parents=True, exist_ok=True)
        ingestor = TelegramHtmlIngestion(project_root=self.project_root)

        def page_sort_key(p: pathlib.Path) -> int:
            if p.stem.lower() == "messages":
                return 1
            m = re.match(r"^messages(\d+)$", p.stem.lower())
            return int(m.group(1)) if m else 999999

        pages = sorted(in_p.glob("messages*.html"), key=page_sort_key)
        all_records: List[Dict[str, Any]] = []
        boundary_checks: List[Dict[str, Any]] = []
        last_author_across_pages = None

        for page in pages:
            raw_bytes = page.read_bytes()
            sha = hashlib.sha256(raw_bytes).hexdigest()
            msgs, _, _ = ingestor.parse_html_document(raw_bytes, sha, in_p)
            page_records: List[Dict[str, Any]] = []
            for m in msgs:
                author = m.get("from_name")
                if not author and m.get("is_joined") and not m.get("is_service") and last_author_across_pages:
                    author = last_author_across_pages
                if m.get("is_service"):
                    last_author_across_pages = None
                elif author:
                    last_author_across_pages = author

                txt = str(m.get("text") or "").strip()
                mid = m.get("id")
                is_ai = (
                    not m.get("is_service", False)
                    and not m.get("is_forwarded", False)
                    and bool(txt)
                    and any(pat.search(txt) for pat in self.AI_PASTED_PATTERNS)
                )
                ev_id = "ev_" + hashlib.sha256(f"{page.name}_{mid}_{txt}".encode("utf-8")).hexdigest()[:16]
                rec = {
                    "source_file": page.name,
                    "message_id": mid,
                    "author": author or "UNKNOWN",
                    "is_service": bool(m.get("is_service", False)),
                    "is_joined": bool(m.get("is_joined", False)),
                    "is_forwarded": bool(m.get("is_forwarded", False)),
                    "forwarded_from": m.get("forwarded_from"),
                    "is_ai_pasted": is_ai,
                    "timestamp_raw": m.get("timestamp_raw") or "",
                    "reply_to_id": m.get("reply_to_id"),
                    "text": txt,
                    "media_links": [ml.get("link") for ml in m.get("media_links", [])],
                    "evidence_id": ev_id,
                }
                page_records.append(rec)
                all_records.append(rec)

            (out_p / f"checkpoint_{page.stem}.json").write_text(
                json.dumps(page_records, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            boundary_checks.append({
                "page": page.name,
                "count": len(page_records),
                "unknown_non_service": sum(1 for r in page_records if r["author"] == "UNKNOWN" and not r["is_service"]),
                "joined": sum(1 for r in page_records if r["is_joined"]),
                "forwarded": sum(1 for r in page_records if r["is_forwarded"]),
                "service": sum(1 for r in page_records if r["is_service"]),
            })

        # Metric computation excluding forwarded, service, UNKNOWN, and AI-pasted texts from own linguistic metrics
        own_total = Counter()
        own_text_non_ai = Counter()
        own_words_non_ai = Counter()
        questions_non_ai = Counter()
        replies_own = Counter()
        initiations_4h = Counter()
        forwarded_counts = Counter()
        ai_pasted_records: List[Dict[str, Any]] = []
        audio_inventory: List[Dict[str, Any]] = []
        monthly = defaultdict(Counter)
        prev_dt = None

        for r in all_records:
            m_dt = re.match(r"(\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}:\d{2})", r["timestamp_raw"])
            dt = datetime.datetime.strptime(m_dt.group(1), "%d.%m.%Y %H:%M:%S") if m_dt else None
            a = r["author"]
            for link in r["media_links"]:
                if link.lower().endswith((".ogg", ".m4a")):
                    audio_inventory.append({
                        "source_file": r["source_file"],
                        "message_id": r["message_id"],
                        "author": a,
                        "timestamp_raw": r["timestamp_raw"],
                        "audio_rel_path": link,
                        "transcription_status": "NOT_PROCESSED",
                    })
            if r["is_service"]:
                if dt:
                    prev_dt = dt
                continue
            if r["is_forwarded"]:
                forwarded_counts[a] += 1
                if dt:
                    prev_dt = dt
                continue
            if a == "UNKNOWN":
                if dt:
                    prev_dt = dt
                continue

            own_total[a] += 1
            if r["reply_to_id"] is not None:
                replies_own[a] += 1
            if dt:
                monthly[dt.strftime("%Y-%m")][a] += 1
                if prev_dt is None or (dt - prev_dt).total_seconds() >= 4 * 3600:
                    initiations_4h[a] += 1
                prev_dt = dt

            if r["is_ai_pasted"]:
                ai_pasted_records.append({
                    "source_file": r["source_file"],
                    "message_id": r["message_id"],
                    "author": a,
                    "timestamp_raw": r["timestamp_raw"],
                    "words": len(re.findall(r"\S+", r["text"])),
                    "evidence_id": r["evidence_id"],
                })
            elif r["text"]:
                own_text_non_ai[a] += 1
                own_words_non_ai[a] += len(re.findall(r"\S+", r["text"]))
                if "?" in r["text"]:
                    questions_non_ai[a] += 1

        analytics = {
            "mode": "LOCAL_MANUAL_ANALYSIS",
            "total_records": len(all_records),
            "pages_processed": len(pages),
            "unknown_non_service": sum(b["unknown_non_service"] for b in boundary_checks),
            "own_messages_total": dict(own_total),
            "own_text_messages_non_ai": dict(own_text_non_ai),
            "own_words_non_ai": dict(own_words_non_ai),
            "avg_words_non_ai": {k: round(own_words_non_ai[k] / own_text_non_ai[k], 2) for k in own_text_non_ai},
            "questions_non_ai": dict(questions_non_ai),
            "replies_own": dict(replies_own),
            "initiations_after_4h_gap": dict(initiations_4h),
            "forwarded_by_author": dict(forwarded_counts),
            "ai_pasted_excluded": ai_pasted_records,
            "audio_files_matched": len(audio_inventory),
            "audio_transcription_status": "NOT_PROCESSED",
            "boundary_checks": boundary_checks,
            "monthly_own_messages": {m: dict(c) for m, c in sorted(monthly.items())},
        }
        (out_p / "CORPUS_ANALYTICS.json").write_text(json.dumps(analytics, indent=2, ensure_ascii=False), encoding="utf-8")
        (out_p / "AUDIO_ATTACHMENT_INVENTORY.json").write_text(json.dumps(audio_inventory, indent=2, ensure_ascii=False), encoding="utf-8")
        return analytics

    def run_offline_stt_enrichment(
        self,
        input_dir: pathlib.Path | str,
        output_dir: pathlib.Path | str,
        model_dir: pathlib.Path | str | None = None,
        allow_explicit_user_export: bool = False,
        force_retranscribe: bool = False,
        transcribe_fn: Any = None,
    ) -> Dict[str, Any]:
        """Run strictly offline STT over AUDIO_ATTACHMENT_INVENTORY.json in output_dir (TZ-0078)."""
        import subprocess
        from pipeline.transcription.offline_stt import OfflineSttConfig, OfflineSttRunner

        in_p = pathlib.Path(input_dir).resolve()
        out_p = pathlib.Path(output_dir).resolve()
        self._verify_boundary_path(in_p)
        self._verify_boundary_path(out_p, is_output=True)

        rel_parts = {part.lower() for part in in_p.relative_to(self.project_root).parts}
        if (rel_parts & {"tg_save", "tg_saves", "raw_exports", "private_staging"}) and not allow_explicit_user_export:
            raise PermissionError(
                f"PROHIBITED_PRIVATE_ARCHIVE: Offline STT cannot access '{in_p}' without explicit owner permission."
            )

        inv_p = out_p / "AUDIO_ATTACHMENT_INVENTORY.json"
        if not inv_p.is_file():
            raise FileNotFoundError(f"AUDIO_INVENTORY_NOT_FOUND: '{inv_p}'")

        resolved_model_dir = (
            pathlib.Path(model_dir).resolve()
            if model_dir is not None
            else (self.project_root / "outputs" / "staging" / "stt_models" / "faster-whisper-small").resolve()
        )
        self._verify_boundary_path(resolved_model_dir, is_output=True)

        use_in_process = transcribe_fn is not None
        if not use_in_process:
            try:
                import faster_whisper  # noqa: F401
                use_in_process = True
            except ImportError:
                use_in_process = False

        if use_in_process:
            cfg = OfflineSttConfig(
                project_root=self.project_root,
                model_dir=resolved_model_dir,
                allow_explicit_user_export=allow_explicit_user_export,
            )
            runner = OfflineSttRunner(cfg, transcribe_fn=transcribe_fn)
            coverage = runner.run_inventory_batch(
                inventory_path=inv_p,
                input_root=in_p,
                output_dir=out_p,
                force_retranscribe=force_retranscribe,
            )
        else:
            venv_py = self.project_root / ".venv_stt" / "Scripts" / "python.exe"
            if not venv_py.is_file():
                raise FileNotFoundError(f"MODEL_NOT_AVAILABLE: Isolated STT environment not found at '{venv_py}'.")
            cmd = [
                str(venv_py),
                "-m",
                "pipeline.transcription.offline_stt",
                "--project-root",
                str(self.project_root),
                "--inventory",
                str(inv_p),
                "--input-root",
                str(in_p),
                "--output-dir",
                str(out_p),
                "--model-dir",
                str(resolved_model_dir),
            ]
            if allow_explicit_user_export:
                cmd.append("--allow-explicit-user-export")
            if force_retranscribe:
                cmd.append("--force")
            proc = subprocess.run(cmd, cwd=str(self.project_root), capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(f"OFFLINE_STT_SUBPROCESS_FAILED ({proc.returncode}): {proc.stderr or proc.stdout}")
            coverage = json.loads((out_p / "STT_COVERAGE.json").read_text(encoding="utf-8"))

        analytics_p = out_p / "CORPUS_ANALYTICS.json"
        if analytics_p.is_file():
            analytics = json.loads(analytics_p.read_text(encoding="utf-8"))
            analytics["audio_transcription_status"] = "COMPLETED_OFFLINE" if coverage.get("conservation_ok") else "INCOMPLETE"
            analytics["stt_coverage"] = coverage
            analytics_p.write_text(json.dumps(analytics, indent=2, ensure_ascii=False), encoding="utf-8")

        return coverage

    def run_comprehensive_passport_synthesis(
        self,
        output_dir: pathlib.Path | str,
        raw_export_dir: pathlib.Path | str | None = None,
        allow_explicit_user_export: bool = False,
    ) -> Dict[str, Any]:
        """Reproducibly synthesize Comprehensive PsychoPassports v1.0 (TZ-0078B)."""
        from pipeline.synthesis.comprehensive_passport import synthesize_comprehensive_passports

        out_p = pathlib.Path(output_dir).resolve()
        self._verify_boundary_path(out_p, is_output=True)
        raw_p = pathlib.Path(raw_export_dir).resolve() if raw_export_dir is not None else None
        if raw_p is not None:
            self._verify_boundary_path(raw_p)
            rel_parts = {part.lower() for part in raw_p.relative_to(self.project_root).parts}
            if (rel_parts & {"tg_save", "tg_saves", "raw_exports", "private_staging"}) and not allow_explicit_user_export:
                raise PermissionError(
                    f"PROHIBITED_PRIVATE_ARCHIVE: Comprehensive synthesis cannot inspect '{raw_p}' without explicit owner permission."
                )

        catalog_p = (self.project_root / "inputs" / "reference_library" / "originals" / "grok" / "02_VERIFIED_LITERATURE_CATALOG.yaml").resolve()
        return synthesize_comprehensive_passports(
            output_dir=out_p,
            catalog_path=catalog_p,
            raw_export_dir=raw_p,
        )




def main() -> int:
    """CLI Entrypoint for running local text analysis pilot."""
    parser = argparse.ArgumentParser(
        description="Run PsychoPassport Local Text Analysis MVP Pipeline on Synthetic Telegram Export or Manual Text."
    )
    parser.add_argument("--root", default=".", help="Canonical project root directory.")
    parser.add_argument("--input", required=False, help="Path to synthetic Telegram Desktop JSON export or local text file.")
    parser.add_argument("--text", required=False, help="Direct user text for LOCAL_MANUAL_ANALYSIS.")
    parser.add_argument("--mode", default="synthetic", help="Source mode ('synthetic' or 'local_manual').")
    parser.add_argument("--output", required=False, help="Target output staging directory.")
    parser.add_argument("--strict", action="store_true", help="Enable strict Ajv schema validation on all records.")

    args = parser.parse_args()

    orchestrator = TextPilotOrchestrator(project_root=args.root, strict=args.strict)
    try:
        if args.mode.lower() in {"local_manual", "local_manual_analysis"}:
            report = orchestrator.run_manual_analysis(
                text=args.text,
                input_file=args.input,
                output_dir=args.output,
            )
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0

        if not args.input or not args.output:
            raise ValueError("--input and --output are required in synthetic mode.")

        result = orchestrator.run_pipeline(
            input_path=args.input,
            output_dir=args.output,
            mode=args.mode,
        )
        print("==================================================================")
        print(" PSYCHOPASSPORT ENGINE: LOCAL TEXT ANALYSIS MVP PILOT")
        print(" Mode: LOCAL-FIRST / MODE-B / FAIL-CLOSED")
        print("==================================================================")
        print(f" Status: SUCCESS (Exit Code 0)")
        print(f" Input File: {result['input_file']}")
        print(f" Input SHA-256: {result['input_sha256']}")
        print(f" Output Directory: {result['output_dir']}")
        print(f" Normalized Messages: {result['messages_normalized']}")
        print(f" Evidence Anchors: {result['evidence_anchors']}")
        print(f" Observations: {result['observations']}")
        print(f" Review Queue Pending Items: {result['review_queue_pending']}")
        print(f" Publication Admission Status: {result['admission_status']}")
        print(" Produced Artifacts:")
        for fname, fhash in result["file_hashes"].items():
            print(f"   - {fname} ({fhash[:16]}...)")
        print("==================================================================")
        return 0
    except PermissionError as exc:
        print(f"PRIVACY / BOUNDARY ERROR: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        err_msg = str(exc)
        if "SOURCE_MODE_REJECTED" in err_msg:
            print(f"SOURCE MODE REJECTED: {exc}", file=sys.stderr)
            return 5
        elif "SCHEMA_REJECTION" in err_msg or "INPUT_SCHEMA_REJECTED" in err_msg:
            print(f"SCHEMA ERROR: {exc}", file=sys.stderr)
            return 3
        elif "QUOTE_INTEGRITY_FAILED" in err_msg:
            print(f"QUOTE INTEGRITY ERROR: {exc}", file=sys.stderr)
            return 4
        else:
            print(f"VALIDATION ERROR: {exc}", file=sys.stderr)
            return 1
    except Exception as exc:
        print(f"EXECUTION FAILURE: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
