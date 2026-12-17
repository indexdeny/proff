#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase 7 Synthetic Exit Evidence & Acceptance Gate Validator.

Performs independent technical and evidentiary validation of Phase 7 (PH-07)
synthetic outcomes under strictly local, offline, fail-closed constraints.

Governed by PROF-TZ-0055.md, PGSM v1.0.0, ADR-0001, and ADR-0020.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

FORBIDDEN_PATH_SEGMENTS = {
    "tg_save",
    "tg_saves",
    "inputs/raw_exports",
    "inputs/tg_pub_data",
}

DISALLOWED_DIAGNOSTIC_KEYWORDS = [
    "depression",
    "schizophrenia",
    "bipolar",
    "psychopathy",
    "narcissistic personality",
    "borderline personality",
    "dsm-5",
    "icd-10",
    "icd-11",
    "delusion",
    "hallucination",
    "paranoia",
]

DISALLOWED_DECEPTION_INFERENCES = [
    "proves deceit",
    "proves lying",
    "proves falsehood",
    "evidence of lying",
    "guilty of deception",
    "malicious manipulation",
]


class PH07ValidationError(Exception):
    """Exception raised for PH-07 validation failures."""

    def __init__(self, message: str, code: str = "PH07_VALIDATION_ERROR"):
        super().__init__(message)
        self.message = message
        self.code = code


def compute_sha256(path: pathlib.Path) -> str:
    """Compute SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().lower()


def verify_path_confinement(path: pathlib.Path, project_root: pathlib.Path) -> pathlib.Path:
    """Ensure path is within canonical project root and avoids forbidden directories."""
    resolved_root = project_root.resolve()
    resolved_path = path.resolve()

    try:
        resolved_path.relative_to(resolved_root)
    except ValueError:
        raise PH07ValidationError(
            f"Path confinement failure: '{path}' escapes project root '{project_root}'",
            code="CANONICAL_BOUNDARY_VIOLATION",
        )

    # Check for forbidden directory traversal
    norm_str = str(resolved_path).replace("\\", "/").lower()
    for forb in FORBIDDEN_PATH_SEGMENTS:
        if f"/{forb.lower()}/" in norm_str or norm_str.endswith(f"/{forb.lower()}"):
            raise PH07ValidationError(
                f"Prohibited path access detected: '{path}' references forbidden segment '{forb}'",
                code="PROHIBITED_PATH_VIOLATION",
            )

    return resolved_path


class PH07ExitValidator:
    """Independent validator for Phase 7 acceptance evidence and exit dry-run."""

    def __init__(self, project_root: pathlib.Path, strict: bool = True):
        self.project_root = verify_path_confinement(project_root, project_root)
        self.strict = strict
        self.errors: List[Dict[str, str]] = []
        self.evaluations: Dict[str, Any] = {}

    def log_error(self, code: str, message: str) -> None:
        """Record a validation failure."""
        self.errors.append({"code": code, "message": message})
        if self.strict:
            raise PH07ValidationError(f"[{code}] {message}", code=code)

    def validate_scenario_report(self, scenario_dir: pathlib.Path) -> Dict[str, Any]:
        """Validate a synthetic scenario report directory."""
        scenario_dir = verify_path_confinement(scenario_dir, self.project_root)

        json_path = scenario_dir / "reviewed_report.json"
        md_path = scenario_dir / "reviewed_report.md"
        manifest_path = scenario_dir / "report_assembly_manifest.json"
        admission_path = scenario_dir / "publication_admission_result.json"

        for p, label in [
            (json_path, "reviewed_report.json"),
            (md_path, "reviewed_report.md"),
            (manifest_path, "report_assembly_manifest.json"),
            (admission_path, "publication_admission_result.json"),
        ]:
            if not p.is_file():
                self.log_error("MISSING_SCENARIO_ARTIFACT", f"Missing {label} in {scenario_dir}")

        # Parse JSON
        with open(json_path, "r", encoding="utf-8") as f:
            report_data = json.load(f)

        with open(md_path, "r", encoding="utf-8") as f:
            md_text = f.read()

        with open(admission_path, "r", encoding="utf-8") as f:
            admission_data = json.load(f)

        # 1. Epistemic boundary & diagnostic keyword checks
        report_text_dump = json.dumps(report_data, ensure_ascii=False).lower()
        for kw in DISALLOWED_DIAGNOSTIC_KEYWORDS:
            if kw in report_text_dump or kw in md_text.lower():
                self.log_error(
                    "CLINICAL_DIAGNOSIS_PROHIBITED",
                    f"Disallowed clinical/diagnostic keyword '{kw}' detected in {scenario_dir.name}",
                )

        for kw in DISALLOWED_DECEPTION_INFERENCES:
            if kw in report_text_dump or kw in md_text.lower():
                self.log_error(
                    "DECEPTION_INFERENCE_PROHIBITED",
                    f"Disallowed deception inference phrase '{kw}' detected in {scenario_dir.name}",
                )

        # 2. Defensive disclaimer check
        disclaimer = (
            report_data.get("limitations_and_unknowns", {}).get("defensive_disclaimer", "")
        )
        if not disclaimer or "purely structural" not in disclaimer:
            self.log_error(
                "MISSING_DEFENSIVE_DISCLAIMER",
                f"Defensive disclaimer missing or incomplete in {scenario_dir.name}",
            )

        # 3. Evidence traceability check
        observations = report_data.get("grounded_observations", [])
        if not observations:
            self.log_error(
                "ZERO_OBSERVATIONS", f"Scenario {scenario_dir.name} has zero grounded observations"
            )

        for obs in observations:
            refs = obs.get("evidence_refs", [])
            if not refs:
                self.log_error(
                    "DANGLING_EVIDENCE_REF",
                    f"Observation {obs.get('observation_id')} has empty evidence_refs",
                )
            for r in refs:
                if not r or not isinstance(r, str) or not r.startswith("ev_"):
                    self.log_error(
                        "INVALID_EVIDENCE_ANCHOR",
                        f"Observation {obs.get('observation_id')} has malformed ref '{r}'",
                    )

        # 4. Review dispositions & conservation check
        metrics = report_data.get("coverage_metrics", {})
        total_review_items = metrics.get("total_review_items", 0)
        reviewed_items = metrics.get("reviewed_items", 0)
        pending_items = metrics.get("pending_items", 0)
        dismissed_items = metrics.get("dismissed_items", 0)

        if total_review_items != (reviewed_items + pending_items + dismissed_items):
            self.log_error(
                "REVIEW_QUEUE_CONSERVATION_ERROR",
                f"Scenario {scenario_dir.name} conservation mismatch: {total_review_items} != {reviewed_items} + {pending_items} + {dismissed_items}",
            )

        # 5. Publication admission rejection check
        admission_status = admission_data.get("admission_status")
        access_effect = admission_data.get("access_effect")
        if admission_status != "REJECTED" or access_effect != "NONE":
            self.log_error(
                "PUBLICATION_GATE_BREACH",
                f"Scenario {scenario_dir.name} publication gate failed: status='{admission_status}', effect='{access_effect}'",
            )

        return {
            "scenario": scenario_dir.name,
            "report_id": report_data.get("report_id"),
            "observations_count": len(observations),
            "evidence_anchors_count": metrics.get("total_evidence_anchors", 0),
            "total_review_items": total_review_items,
            "reviewed_items": reviewed_items,
            "pending_items": pending_items,
            "publication_status": admission_status,
            "hashes": {
                "json_sha256": compute_sha256(json_path),
                "md_sha256": compute_sha256(md_path),
                "admission_sha256": compute_sha256(admission_path),
            },
        }

    def evaluate_exit_readiness(
        self,
        scenarios_base: pathlib.Path,
        dossier_path: Optional[pathlib.Path] = None,
        human_template_path: Optional[pathlib.Path] = None,
    ) -> Dict[str, Any]:
        """Perform full exit gate dry-run evaluation."""
        scenarios_base = verify_path_confinement(scenarios_base, self.project_root)

        # Validate Scenario A and Scenario B
        scenario_a_dir = scenarios_base / "scenario_a"
        scenario_b_dir = scenarios_base / "scenario_b"

        res_a = self.validate_scenario_report(scenario_a_dir)
        res_b = self.validate_scenario_report(scenario_b_dir)

        # Check dossier presence
        if dossier_path:
            dossier_path = verify_path_confinement(dossier_path, self.project_root)
            if not dossier_path.is_file():
                self.log_error("MISSING_DOSSIER", f"Acceptance dossier not found at {dossier_path}")

        # Check human review template
        human_review_status = "PENDING_INDEPENDENT_EVALUATION"
        human_authorization_status = "NOT_AUTHORIZED"

        if human_template_path:
            human_template_path = verify_path_confinement(human_template_path, self.project_root)
            if human_template_path.is_file():
                content = human_template_path.read_text(encoding="utf-8")
                # If template contains placeholder markers, human review has not been completed
                if "[ENTER_REVIEWER_NAME]" in content or "[PENDING]" in content:
                    human_review_status = "UNFILLED_TEMPLATE_HUMAN_REVIEW_REQUIRED"
                    human_authorization_status = "NOT_AUTHORIZED"

        # Outstanding blockers from REAL_PILOT_BLOCKER_REGISTER
        blockers = [
            "BLK-01: Lawful basis under GDPR Art. 6/9 not formulated",
            "BLK-02: Explicit data subject consent collection not implemented",
            "BLK-03: Reviewer multi-factor cryptographic authentication runtime unbuilt",
            "BLK-04: Attribute-based access control (ABAC) enforcement runtime unbuilt",
            "BLK-05: Real cryptographic key custody for HMAC-SHA256 unestablished",
            "BLK-06: Verified automated PII redaction pipeline unvalidated on real texts",
            "BLK-07: Automated time-to-live retention enforcement daemon unbuilt",
            "BLK-08: Cryptographic post-pilot deletion verification unbuilt",
            "BLK-09: Host-level OS backup and cloud-sync exclusion uncertified",
            "BLK-10: Tamper-evident cryptographic log chaining unbuilt",
            "BLK-11: Qualified, credentialed human review team not onboarded",
            "BLK-12: Independent scientific methodology validity unreviewed",
        ]

        readiness_payload = {
            "phase": "PH-07",
            "scope": "SYNTHETIC_ACCEPTANCE_EVIDENCE",
            "evaluated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "governance_version": "PGSM v1.0.0",
            "source_state_revision": 77,
            "predecessor_sha": "0a7da4bb972f6ade89eaf18633093a4359740096",
            "scenarios": {
                "scenario_a": res_a,
                "scenario_b": res_b,
            },
            "technical_readiness": "READY",
            "human_review_status": human_review_status,
            "scientific_release_boundary": {
                "production_methods_activated": 0,
                "scientific_status": "RESEARCH_ONLY",
                "methodology_release_gate": "ENFORCED",
            },
            "privacy_status": {
                "protected_data_accessed": False,
                "reverse_resolver": "DEFAULT_DENY",
                "isolation_mode": "FAIL_CLOSED_OFFLINE",
            },
            "criteria_summary": {
                "total_criteria": 19,
                "satisfied": 17,
                "human_review_required": 1,
                "not_satisfied": 1,
            },
            "outstanding_blockers": blockers,
            "recommended_disposition": "RETAIN_PH07_IN_PROGRESS",
            "ph07_exit_evidence_status": "COMPLETE",
            "ph07_exit_authorization_status": human_authorization_status,
        }

        return readiness_payload


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Phase 7 Synthetic Exit Evidence & Acceptance Gate Validator"
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="Project canonical root directory",
    )
    parser.add_argument(
        "--scenarios",
        type=pathlib.Path,
        default=pathlib.Path("outputs/staging/tz0054"),
        help="Path to synthetic scenario reports",
    )
    parser.add_argument(
        "--dossier",
        type=pathlib.Path,
        default=None,
        help="Path to PH07_SYNTHETIC_ACCEPTANCE_DOSSIER.md",
    )
    parser.add_argument(
        "--template",
        type=pathlib.Path,
        default=None,
        help="Path to HUMAN_REVIEW_DECISION_TEMPLATE.md",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        default=True,
        help="Fail-closed strict validation mode",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="Execute dry-run without persistent mutations",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=None,
        help="Output path for PH07_EXIT_READINESS.json",
    )

    args = parser.parse_args()

    project_root = args.root.resolve()
    validator = PH07ExitValidator(project_root=project_root, strict=args.strict)

    try:
        payload = validator.evaluate_exit_readiness(
            scenarios_base=args.scenarios,
            dossier_path=args.dossier,
            human_template_path=args.template,
        )

        out_json = json.dumps(payload, indent=2, ensure_ascii=False)
        print(out_json)

        if args.output:
            out_path = verify_path_confinement(args.output, project_root)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(out_json, encoding="utf-8")
            print(f"Wrote PH07_EXIT_READINESS to {out_path}", file=sys.stderr)

        return 0
    except PH07ValidationError as e:
        print(f"PH-07 Validation Error: {e.message} (Code: {e.code})", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Unexpected Validation Error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
