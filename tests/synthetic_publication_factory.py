# -*- coding: utf-8 -*-
"""Synthetic Publication Factory for Isolated Test Execution (TZ-0024).

Generates self-contained, schema-compliant synthetic publication suites in
isolated temporary directories under the canonical project root. Eliminates
cross-test execution order dependencies and persistent output overwrites.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional

from pipeline.analyzers.evidence_contracts import (
    EvidenceEngine,
    ObservationCategory,
)
from pipeline.ingestion.telegram_json import IngestionStatus, TelegramJsonIngestion
from pipeline.synthesis.report_draft import ReportDraftBuilder


class SyntheticPublicationFactory:
    """Factory for generating isolated, schema-valid synthetic publication suites."""

    @classmethod
    def create_publication_suite(
        cls,
        target_dir: Path,
        pilot_kind: str = "direct",
        governed: bool = False,
        task_id: str = "TZ-0024",
        project_root: Optional[Path] = None,
    ) -> Path:
        """Create and publish a single valid synthetic publication suite into target_dir."""
        if project_root is None:
            project_root = Path(__file__).resolve().parent.parent

        target_dir = Path(target_dir)
        target_dir.mkdir(parents=True, exist_ok=True)

        fixtures_dir = project_root / "tests" / "fixtures" / "telegram"
        if pilot_kind == "group":
            source_file = "synthetic_group.json"
        else:
            source_file = "synthetic_direct_1to1.json"

        source_json_path = fixtures_dir / source_file
        if not source_json_path.exists():
            raise FileNotFoundError(f"Required synthetic fixture missing: {source_json_path}")

        # Ingestion step in isolated staging directory
        ingestion = TelegramJsonIngestion(project_root=project_root, overwrite=True)
        staging_ingest = target_dir / "_staging_ingest"
        staging_ingest.mkdir(parents=True, exist_ok=True)
        try:
            ingest_res = ingestion.process_file(source_json_path, staging_ingest)
            if ingest_res.status != IngestionStatus.COMPLETED:
                raise RuntimeError(f"Factory ingestion failed for {source_file}: {ingest_res.error_message}")

            norm_jsonl = staging_ingest / "messages.jsonl"
            messages: List[Dict[str, Any]] = []
            with open(norm_jsonl, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        messages.append(json.loads(line))
        finally:
            if staging_ingest.exists():
                shutil.rmtree(staging_ingest, ignore_errors=False)

        evidence_engine = EvidenceEngine(project_root=project_root, overwrite=True)
        anchors = evidence_engine.create_evidence_anchors_from_messages(messages)
        ev_map = {a["evidence_id"]: a for a in anchors}
        msg_map = {a["evidence_id"]: messages[a["source_ref"]["source_record_index"]] for a in anchors}

        if pilot_kind == "group":
            obs_list = []
            obs_configs = [
                (anchors[0], "Фіксація сервісної події запрошення учасників до робочої групи.", ObservationCategory.STRUCTURAL_METADATA_PRESENT.value, None),
                (anchors[1], "Текст ранкової синхронізації присутній у груповому чаті.", ObservationCategory.MESSAGE_TEXT_PRESENT.value, None),
                (anchors[2], "Зафіксовано повідомлення-відповідь на ранкову синхронізацію.", ObservationCategory.REPLY_REFERENCE_PRESENT.value, None),
            ]
            for anchor, obs_text, cat_val, _ in obs_configs:
                ev_id = anchor["evidence_id"]
                obs_origin = "structural_predicate_evaluator"
                obs_item = {
                    "contract_version": "1.1.0",
                    "observation_id": EvidenceEngine.derive_observation_id(
                        obs_text, [ev_id], origin=obs_origin, contract_version="1.1.0"
                    ),
                    "observation_text": obs_text,
                    "evidence_refs": [ev_id],
                    "observation_origin": obs_origin,
                    "observation_category": cat_val,
                    "provenance": {"created_by_task": task_id, "schema_version": "1.1.0"},
                }
                val_ok, errs, trust = evidence_engine.validate_observation(
                    obs_item, ev_map, normalized_messages_by_anchor=msg_map, return_trust_status=True
                )
                if not val_ok:
                    raise RuntimeError(f"Factory group observation validation failed: {errs}")
                obs_item["claim_verification_status"] = trust["claim_verification_status"]
                obs_item["source_reference_status"] = trust["source_reference_status"]
                obs_item["quote_integrity_status"] = trust["quote_integrity_status"]
                obs_list.append(obs_item)
        else:
            obs_text = "Текст привітання присутній у першому повідомленні особистого чату."
            ev1 = anchors[0]["evidence_id"]
            obs_origin = "structural_predicate_evaluator"
            obs_item = {
                "contract_version": "1.1.0",
                "observation_id": EvidenceEngine.derive_observation_id(
                    obs_text, [ev1], origin=obs_origin, contract_version="1.1.0"
                ),
                "observation_text": obs_text,
                "evidence_refs": [ev1],
                "observation_origin": obs_origin,
                "observation_category": ObservationCategory.MESSAGE_TEXT_PRESENT.value,
                "quoted_text": "Привет!",
                "provenance": {"created_by_task": task_id, "schema_version": "1.1.0"},
            }
            val_ok, errs, trust = evidence_engine.validate_observation(
                obs_item, ev_map, normalized_messages_by_anchor=msg_map, return_trust_status=True
            )
            if not val_ok:
                raise RuntimeError(f"Factory direct observation validation failed: {errs}")
            obs_item["claim_verification_status"] = trust["claim_verification_status"]
            obs_item["source_reference_status"] = trust["source_reference_status"]
            obs_item["quote_integrity_status"] = trust["quote_integrity_status"]
            obs_list = [obs_item]

        source_dataset_ref = {
            "chat_id": messages[0]["chat_id"],
            "source_hash": ingest_res.source_sha256,
            "source_file": source_file,
            "message_count": len(messages),
        }

        builder = ReportDraftBuilder(project_root=project_root)
        queue_version = "1.1.0"
        rep, queue, val = builder.assemble_report_and_queue(
            source_dataset_ref=source_dataset_ref,
            observations=obs_list,
            hypotheses=[],
            evidence_anchors_by_id=ev_map,
            normalized_messages_by_anchor=msg_map,
            review_queue_contract_version=queue_version,
        )

        policy = builder.create_default_publication_policy(task_id=task_id) if governed else None
        builder.publish(target_dir, rep, queue, val, overwrite=True, publication_policy=policy)
        return target_dir

    @classmethod
    def create_isolated_pilot_bundle(
        cls,
        base_dir: Path,
        project_root: Optional[Path] = None,
        task_id: str = "TZ-0024",
    ) -> Dict[str, Path]:
        """Create all four standard/governed direct/group suites under base_dir."""
        base_dir = Path(base_dir)
        base_dir.mkdir(parents=True, exist_ok=True)
        return {
            "direct_standard": cls.create_publication_suite(
                base_dir / "pilot_direct_standard",
                pilot_kind="direct",
                governed=False,
                task_id=task_id,
                project_root=project_root,
            ),
            "direct_governed": cls.create_publication_suite(
                base_dir / "pilot_direct_governed",
                pilot_kind="direct",
                governed=True,
                task_id=task_id,
                project_root=project_root,
            ),
            "group_standard": cls.create_publication_suite(
                base_dir / "pilot_group_standard",
                pilot_kind="group",
                governed=False,
                task_id=task_id,
                project_root=project_root,
            ),
            "group_governed": cls.create_publication_suite(
                base_dir / "pilot_group_governed",
                pilot_kind="group",
                governed=True,
                task_id=task_id,
                project_root=project_root,
            ),
        }
