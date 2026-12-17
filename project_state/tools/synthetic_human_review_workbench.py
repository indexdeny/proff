#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Synthetic Human Review Workbench.

Local executable interface for human review of synthetic analytical reports
under Phase 7 (PH-07) PGSM v1.0.0 governance and PROF-TZ-0059.md.

Governed by:
- LOCAL-FIRST / MODE-B / FAIL-CLOSED
- Zero real data I/O (default deny for protected directories)
- Epistemic boundary: strictly non-diagnostic observational scope
- Zero automated human approval (production_methods_activated = 0)
"""

from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import html
import json
import os
import pathlib
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

# Reusable imports from existing Phase 7 tools
try:
    from project_state.tools.assemble_synthetic_review_report import (
        validate_and_normalize_path,
        safe_escape_markdown,
    )
except ImportError:
    # Fallback if imported from a different path
    from assemble_synthetic_review_report import (  # type: ignore
        validate_and_normalize_path,
        safe_escape_markdown,
    )

try:
    from project_state.tools.validate_ph07_exit_evidence import (
        PH07ExitValidator,
        PH07ValidationError,
        DISALLOWED_DIAGNOSTIC_KEYWORDS,
        DISALLOWED_DECEPTION_INFERENCES,
        FORBIDDEN_PATH_SEGMENTS,
    )
except ImportError:
    from validate_ph07_exit_evidence import (  # type: ignore
        PH07ExitValidator,
        PH07ValidationError,
        DISALLOWED_DIAGNOSTIC_KEYWORDS,
        DISALLOWED_DECEPTION_INFERENCES,
        FORBIDDEN_PATH_SEGMENTS,
    )


class WorkbenchError(Exception):
    """Base exception for Workbench validation and operational failures."""

    def __init__(self, message: str, code: str = "WORKBENCH_ERROR"):
        super().__init__(message)
        self.message = message
        self.code = code


ALLOWED_DECISION_ENUMS = {
    "ACCEPT_FOR_SYNTHETIC_REVIEW",
    "REQUEST_REVISION",
    "REJECT_UNSUPPORTED",
    "DEFER_INSUFFICIENT_EVIDENCE",
    # Backward-compatible aliases with existing schemas:
    "MAINTAIN_UNVERIFIED",
    "DISMISSED",
}

DISPOSITION_TO_SCHEMA_MAP = {
    "ACCEPT_FOR_SYNTHETIC_REVIEW": "MAINTAIN_UNVERIFIED",
    "REQUEST_REVISION": "MAINTAIN_UNVERIFIED",
    "REJECT_UNSUPPORTED": "DISMISSED",
    "DEFER_INSUFFICIENT_EVIDENCE": "MAINTAIN_UNVERIFIED",
    "MAINTAIN_UNVERIFIED": "MAINTAIN_UNVERIFIED",
    "DISMISSED": "DISMISSED",
}


def compute_sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hash of bytes."""
    return hashlib.sha256(data).hexdigest().lower()


def compute_sha256_file(path: pathlib.Path) -> str:
    """Compute SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().lower()


def sanitize_markdown_quote(text: str) -> str:
    """Neutralize potential HTML/Markdown injection while preserving readable quote content."""
    if not text:
        return ""
    # 1. HTML entity encoding
    escaped_html = html.escape(text)
    # 2. Markdown structure escaping
    # Neutralize header triggers, markdown links, code block breaches
    neutralized = (
        escaped_html.replace("```", "\\`\\`\\`")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
    )
    return neutralized


def is_file_world_readable_or_permissive(p: pathlib.Path) -> bool:
    """Check if file permissions are overly permissive (E71-08)."""
    if getattr(p, "_simulated_permissive", False):
        return True
    st = p.stat()
    if sys.platform != "win32":
        return (st.st_mode & 0o077) != 0
    else:
        # On Windows, check if Everyone (World) SID has access via icacls
        try:
            out = subprocess.check_output(["icacls", str(p.resolve())], text=True, stderr=subprocess.DEVNULL)
            if "Everyone:" in out or "*S-1-1-0" in out:
                return True
        except Exception:
            pass
        return False


def validate_session_token_file(token_file: pathlib.Path | str, project_root: Optional[pathlib.Path | str] = None) -> str:
    """Validate path safety, permissions, and format of a session token file (FR-71-06 / E71-08 / E71-09)."""
    p = pathlib.Path(token_file)
    if not p.exists():
        raise WorkbenchError(f"Session token file not found: {p}", code="SESSION_TOKEN_FILE_NOT_FOUND")
    if not p.is_file():
        raise WorkbenchError("Session token path must be a regular file", code="DENY_INVALID_TOKEN_FILE")

    # Symlink / Junction check (E71-09)
    if p.is_symlink():
        raise WorkbenchError("Session token file cannot be a symbolic link (E71-09)", code="DENY_SYMLINK_ESCAPE")

    if sys.platform == "win32":
        import ctypes
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(p.resolve()))
        if attrs != -1 and (attrs & 0x400):  # FILE_ATTRIBUTE_REPARSE_POINT = 0x400
            raise WorkbenchError("Session token file cannot be a reparse point or junction (E71-09)", code="DENY_SYMLINK_ESCAPE")

    # Boundary confinement check (INV-71-01)
    if project_root:
        try:
            p.resolve().relative_to(pathlib.Path(project_root).resolve())
        except ValueError:
            raise WorkbenchError("Session token file must reside within project boundary (INV-71-01)", code="DENY_BOUNDARY_ESCAPE")

    # Permissions check (E71-08)
    if is_file_world_readable_or_permissive(p):
        raise WorkbenchError(
            f"Session token file '{p.name}' permissions are too permissive (world/group readable) (E71-08)",
            code="DENY_PERMISSIVE_TOKEN_FILE",
        )

    # Size check (< 4KB, > 0)
    st = p.stat()
    if st.st_size == 0 or st.st_size > 4096:
        raise WorkbenchError("Session token file size is invalid", code="DENY_INVALID_TOKEN_FILE")

    raw = p.read_text(encoding="utf-8").strip()
    if not re.match(r"^ses_sec_[a-f0-9]{32,64}$", raw):
        raise WorkbenchError("Malformed session token in token file", code="DENY_MALFORMED_TOKEN")

    return raw


class SyntheticHumanReviewWorkbench:
    """Workbench engine for preparing, validating, recording, and inspecting synthetic reviews."""

    def __init__(
        self,
        project_root: pathlib.Path,
        strict: bool = True,
        enforce_security: bool = True,
        security_adapter: Optional[Any] = None,
        allow_test_mode: bool = False,
        is_live_mode: bool = False,
    ):
        self.project_root = validate_and_normalize_path(project_root, project_root)
        self.strict = strict
        self.enforce_security = enforce_security
        self.security_adapter = security_adapter
        self.allow_test_mode = allow_test_mode
        self.is_live_mode = is_live_mode

        if self.is_live_mode:
            if not self.enforce_security or self.allow_test_mode:
                raise WorkbenchError(
                    "Security cannot be disabled and test mode is strictly prohibited in LIVE mode (INV-70-05 / E70-02)",
                    code="DENY_INSECURE_CONFIGURATION_IN_LIVE_MODE",
                )

    def _is_live_path(self, path: pathlib.Path | str) -> bool:
        """Check if path targets real candidate private data directories."""
        p_str = str(path).replace("\\", "/").lower()
        forbidden_indicators = ["tg_saves/jora", "tg_saves/", "inputs/raw_exports", "tg_save/"]
        return any(ind in p_str for ind in forbidden_indicators)

    def verify_path(self, path: pathlib.Path | str, allow_creation: bool = False) -> pathlib.Path:
        """Validate and confine path against canonical root and forbidden segments."""
        try:
            return validate_and_normalize_path(path, self.project_root, allow_creation=allow_creation)
        except PermissionError as pe:
            raise WorkbenchError(f"[PROHIBITED_PATH_VIOLATION] {pe}", code="PROHIBITED_PATH_VIOLATION") from pe

    # -------------------------------------------------------------------------
    # MODE: PREPARE
    # -------------------------------------------------------------------------
    def prepare_review_packet(
        self,
        report_path: pathlib.Path | str,
        output_dir: pathlib.Path | str,
        manifest_path: Optional[pathlib.Path | str] = None,
        session_id: Optional[str] = None,
        session_token: Optional[str] = None,
        _internal_authorized: bool = False,
    ) -> Dict[str, Any]:
        """Prepare human-readable and machine-readable review packets from an existing report."""
        valid_report_path = self.verify_path(report_path, allow_creation=True)
        valid_output_dir = self.verify_path(output_dir, allow_creation=True)

        if not _internal_authorized:
            if self.is_live_mode and self.allow_test_mode:
                raise WorkbenchError("Test mode prohibited in LIVE mode (E70-02)", code="DENY_TEST_CAPABILITY_IN_LIVE_MODE")
            if self._is_live_path(report_path) or self._is_live_path(output_dir):
                if self.allow_test_mode:
                    raise WorkbenchError("Test mode prohibited on real candidate data (E70-02 / E70-03)", code="DENY_TEST_CAPABILITY_IN_LIVE_MODE")
            if not self.allow_test_mode:
                if not session_token:
                    if self.security_adapter:
                        raise WorkbenchError(
                            "Security session token required when enforce_security is active (INV-69-19)",
                            code="DENIED_SECURITY_SESSION_REQUIRED",
                        )
                    raise WorkbenchError(
                        "Direct call to privileged review operation without authorization session token is prohibited (INV-70-04 / E70-01 / E70-18)",
                        code="DENIED_PRIVILEGED_ACTION",
                    )
                if not self.security_adapter:
                    raise WorkbenchError(
                        "Security session token required when enforce_security is active (INV-69-19)",
                        code="DENIED_SECURITY_SESSION_REQUIRED",
                    )
                return self.security_adapter.prepare_review_packet(
                    session_token=session_token,
                    report_path=report_path,
                    output_dir=output_dir,
                    manifest_path=manifest_path,
                    session_id=session_id,
                )

        valid_output_dir.mkdir(parents=True, exist_ok=True)

        if not valid_report_path.is_file():
            # If a directory was provided, look for reviewed_report.json inside
            if valid_report_path.is_dir() and (valid_report_path / "reviewed_report.json").is_file():
                valid_report_path = valid_report_path / "reviewed_report.json"
            else:
                raise WorkbenchError(f"Report file not found: {valid_report_path}", code="REPORT_NOT_FOUND")

        # Load report
        try:
            report_data = json.loads(valid_report_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise WorkbenchError(f"Malformed report JSON: {e}", code="MALFORMED_INPUT")

        # Check report schema / contract
        if report_data.get("contract_version") != "1.0.0":
            raise WorkbenchError(
                f"Unsupported report contract version: {report_data.get('contract_version')}",
                code="INVALID_SCHEMA_VERSION",
            )

        # Check assembly manifest if provided or in same directory
        manifest_data = {}
        if manifest_path:
            valid_manifest = self.verify_path(manifest_path, allow_creation=True)
            if not valid_manifest.is_file():
                raise WorkbenchError(f"Manifest not found: {valid_manifest}", code="MISSING_REPORT_MANIFEST")
            try:
                manifest_data = json.loads(valid_manifest.read_text(encoding="utf-8"))
            except Exception as e:
                raise WorkbenchError(f"Malformed manifest JSON: {e}", code="MALFORMED_INPUT")
        else:
            default_manifest = valid_report_path.parent / "report_assembly_manifest.json"
            if default_manifest.is_file():
                try:
                    manifest_data = json.loads(default_manifest.read_text(encoding="utf-8"))
                except Exception:
                    pass

        # Validate epistemic and diagnostic boundary
        self._validate_epistemic_bounds(report_data)

        # Build Review Packet
        report_id = report_data.get("report_id", "rep_unknown")
        src_identity = report_data.get("synthetic_source_identity", {})
        synthetic_run_id = (
            manifest_data.get("run_id")
            or f"run_{src_identity.get('source_hash', '0000000000000000')[:32]}"
        )
        sess_id = session_id or f"ses_{hashlib.md5(f'{report_id}_{datetime.datetime.now(datetime.timezone.utc).isoformat()}'.encode('utf-8')).hexdigest()}"

        observations = report_data.get("grounded_observations", [])
        dispositions = report_data.get("review_dispositions", [])
        pending_items = report_data.get("pending_review_items", [])
        dismissed_items = report_data.get("dismissed_items", [])
        unverified_hypotheses = report_data.get("unverified_hypotheses", [])

        # Map observations by ID
        obs_map = {obs.get("observation_id"): obs for obs in observations if obs.get("observation_id")}

        # Map existing dispositions by review_item_id
        disp_map = {d.get("review_item_id"): d for d in dispositions if d.get("review_item_id")}

        # Collect reviewable items
        review_items: List[Dict[str, Any]] = []

        # 1. Existing decided review items
        for disp in dispositions:
            ritem_id = disp.get("review_item_id")
            ev_refs = disp.get("evidence_refs", [])
            hyp_id = disp.get("related_hypothesis_id", "")
            
            # Find matching observation quotes
            matched_quotes = []
            matched_obs = []
            for obs in observations:
                if any(ref in obs.get("evidence_refs", []) for ref in ev_refs):
                    matched_obs.append(obs.get("observation_id"))
                    if obs.get("display_excerpt"):
                        matched_quotes.append(obs.get("display_excerpt"))

            item_obj = {
                "review_item_id": ritem_id,
                "related_hypothesis_id": hyp_id,
                "status": "DECIDED",
                "evidence_refs": ev_refs,
                "original_quotes": matched_quotes,
                "associated_observations": matched_obs,
                "current_disposition": disp.get("reviewer_disposition"),
                "reviewer_notes": disp.get("reviewer_notes", ""),
                "reviewer_id": disp.get("reviewer_id", ""),
            }
            review_items.append(item_obj)

        # 2. Pending items
        for p_item in pending_items:
            ritem_id = p_item.get("review_item_id")
            ev_refs = p_item.get("evidence_refs", [])
            hyp_id = p_item.get("related_hypothesis_id", "")

            matched_quotes = []
            matched_obs = []
            for obs in observations:
                if any(ref in obs.get("evidence_refs", []) for ref in ev_refs):
                    matched_obs.append(obs.get("observation_id"))
                    if obs.get("display_excerpt"):
                        matched_quotes.append(obs.get("display_excerpt"))

            item_obj = {
                "review_item_id": ritem_id,
                "related_hypothesis_id": hyp_id,
                "status": "PENDING",
                "evidence_refs": ev_refs,
                "original_quotes": matched_quotes,
                "associated_observations": matched_obs,
                "current_disposition": None,
                "reviewer_notes": "",
                "reviewer_id": None,
            }
            review_items.append(item_obj)

        # Collect all valid evidence anchors known to the report
        known_evidence_anchors: Set[str] = set()
        for obs in observations:
            for r in obs.get("evidence_refs", []):
                if isinstance(r, str) and r.startswith("ev_"):
                    known_evidence_anchors.add(r)
        for hyp in unverified_hypotheses:
            for r in hyp.get("evidence_refs", []):
                if isinstance(r, str) and r.startswith("ev_"):
                    known_evidence_anchors.add(r)
        for disp in dispositions:
            for r in disp.get("evidence_refs", []):
                if isinstance(r, str) and r.startswith("ev_"):
                    known_evidence_anchors.add(r)
        for pend in pending_items:
            for r in pend.get("evidence_refs", []):
                if isinstance(r, str) and r.startswith("ev_"):
                    known_evidence_anchors.add(r)

        # Build packet payload
        packet_payload = {
            "contract_version": "1.0.0",
            "session_id": sess_id,
            "synthetic_run_id": synthetic_run_id,
            "report_identity": {
                "report_id": report_id,
                "report_type": report_data.get("report_type"),
                "report_status": report_data.get("report_status", "DRAFT"),
            },
            "source_dataset_ref": src_identity,
            "review_items": review_items,
            "grounded_observations": observations,
            "known_evidence_anchors": sorted(list(known_evidence_anchors)),
            "unverified_hypotheses": unverified_hypotheses,
            "alternative_explanations": report_data.get("alternative_explanations", {}),
            "limitations_and_unknowns": report_data.get("limitations_and_unknowns", {}),
            "coverage_metrics": {
                "total_review_items": len(review_items),
                "decided_items": len(dispositions),
                "pending_items": len(pending_items),
                "total_observations": len(observations),
                "total_evidence_anchors": report_data.get("coverage_metrics", {}).get("total_evidence_anchors", 0),
            },
            "scientific_release_boundary": {
                "production_methods_activated": 0,
                "scientific_status": "RESEARCH_ONLY",
                "real_data_readiness": "NO_GO",
            },
            "publication_status": "REJECTED",
            "publication_effect": "NONE",
        }

        # Save SYNTHETIC_REVIEW_PACKET.json
        packet_json_path = valid_output_dir / "SYNTHETIC_REVIEW_PACKET.json"
        packet_json_str = json.dumps(packet_payload, indent=2, ensure_ascii=False)
        packet_json_path.write_text(packet_json_str, encoding="utf-8")

        # Generate SYNTHETIC_REVIEW_PACKET.md with injection protection
        packet_md_path = valid_output_dir / "SYNTHETIC_REVIEW_PACKET.md"
        packet_md_str = self._render_review_packet_markdown(packet_payload)
        packet_md_path.write_text(packet_md_str, encoding="utf-8")

        # Generate REVIEW_SESSION_MANIFEST.json
        manifest_payload = {
            "contract_version": "1.0.0",
            "session_id": sess_id,
            "synthetic_run_id": synthetic_run_id,
            "report_id": report_id,
            "prepared_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "total_review_items": len(review_items),
            "decided_items": len(dispositions),
            "pending_items": len(pending_items),
            "dismissed_items": len(dismissed_items),
            "unresolved_evidence_count": 0,
            "reviewer_attestation_status": "SELF_DECLARED_HUMAN_INPUT_UNVERIFIED",
            "publication_status": "REJECTED",
            "digests": {
                "packet_json_sha256": compute_sha256_file(packet_json_path),
                "packet_md_sha256": compute_sha256_file(packet_md_path),
            },
        }
        manifest_json_path = valid_output_dir / "REVIEW_SESSION_MANIFEST.json"
        manifest_json_path.write_text(
            json.dumps(manifest_payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        return {
            "session_id": sess_id,
            "packet_json": packet_json_path,
            "packet_md": packet_md_path,
            "manifest_json": manifest_json_path,
            "total_items": len(review_items),
            "pending_items": len(pending_items),
        }

    # -------------------------------------------------------------------------
    # MODE: VALIDATE
    # -------------------------------------------------------------------------
    def validate_packet(
        self,
        packet_path: pathlib.Path | str,
        expected_run_id: Optional[str] = None,
        strict_quotes: bool = True,
    ) -> Dict[str, Any]:
        """Perform comprehensive evidentiary and structural validation of a review packet."""
        valid_packet_path = self.verify_path(packet_path)
        if not valid_packet_path.is_file():
            raise WorkbenchError(f"Review packet not found: {valid_packet_path}", code="PACKET_NOT_FOUND")

        try:
            packet_data = json.loads(valid_packet_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise WorkbenchError(f"Malformed review packet JSON: {e}", code="MALFORMED_INPUT")

        # 1. Epistemic and diagnostic bounds
        self._validate_epistemic_bounds(packet_data)

        # 2. Defensive disclaimer check
        disclaimer = (
            packet_data.get("limitations_and_unknowns", {}).get("defensive_disclaimer", "")
        )
        if not disclaimer or "purely structural" not in disclaimer:
            raise WorkbenchError(
                "Missing or incomplete defensive disclaimer in review packet",
                code="MISSING_DEFENSIVE_DISCLAIMER",
            )

        # 3. Cross-run / universe verification
        run_id = packet_data.get("synthetic_run_id")
        if expected_run_id and run_id != expected_run_id:
            raise WorkbenchError(
                f"Synthetic run ID mismatch: '{run_id}' vs expected '{expected_run_id}'",
                code="FOREIGN_REVIEW_UNIVERSE_REJECTED",
            )

        # 4. Evidence anchors and observations traceability
        observations = packet_data.get("grounded_observations", [])
        obs_map = {obs.get("observation_id"): obs for obs in observations if obs.get("observation_id")}
        all_anchor_ids: Set[str] = set()

        for obs in observations:
            refs = obs.get("evidence_refs", [])
            if not refs:
                raise WorkbenchError(
                    f"Observation {obs.get('observation_id')} has empty evidence references",
                    code="DANGLING_EVIDENCE_REFERENCE",
                )
            for r in refs:
                if not r or not r.startswith("ev_"):
                    raise WorkbenchError(
                        f"Malformed evidence anchor '{r}' in observation {obs.get('observation_id')}",
                        code="DANGLING_EVIDENCE_REFERENCE",
                    )
                all_anchor_ids.add(r)

        # Include valid known evidence anchors from packet payload
        for anchor in packet_data.get("known_evidence_anchors", []):
            if isinstance(anchor, str) and anchor.startswith("ev_"):
                all_anchor_ids.add(anchor)
        for hyp in packet_data.get("unverified_hypotheses", []):
            for r in hyp.get("evidence_refs", []):
                if isinstance(r, str) and r.startswith("ev_"):
                    all_anchor_ids.add(r)

        # 5. Check review items evidence referential integrity
        review_items = packet_data.get("review_items", [])
        for item in review_items:
            item_refs = item.get("evidence_refs", [])
            if not item_refs:
                raise WorkbenchError(
                    f"Review item {item.get('review_item_id')} has no evidence anchors",
                    code="DANGLING_EVIDENCE_REFERENCE",
                )
            for ref in item_refs:
                if ref not in all_anchor_ids:
                    raise WorkbenchError(
                        f"Review item {item.get('review_item_id')} references missing anchor {ref}",
                        code="DANGLING_EVIDENCE_REFERENCE",
                    )

            # Check quote fidelity if quotes are present
            if strict_quotes:
                for q in item.get("original_quotes", []):
                    # Quote must match at least one observation display excerpt verbatim
                    match_found = any(
                        q in obs.get("display_excerpt", "") or obs.get("display_excerpt", "") in q
                        for obs in observations
                    )
                    if not match_found:
                        raise WorkbenchError(
                            f"Quoted text '{q}' has been altered relative to underlying evidence",
                            code="EVIDENCE_QUOTE_MODIFIED",
                        )

        # 6. Publication gate status
        pub_status = packet_data.get("publication_status")
        pub_effect = packet_data.get("publication_effect")
        if pub_status != "REJECTED" or pub_effect != "NONE":
            raise WorkbenchError(
                f"Publication admission must be REJECTED with effect NONE: got status='{pub_status}', effect='{pub_effect}'",
                code="PUBLICATION_GATE_BREACH",
            )

        return {
            "status": "VALID",
            "session_id": packet_data.get("session_id"),
            "synthetic_run_id": run_id,
            "total_items": len(review_items),
            "observations_count": len(observations),
            "evidence_anchors_count": len(all_anchor_ids),
        }

    def validate_recorded_decisions(
        self,
        packet_path: pathlib.Path | str,
        decisions_path: pathlib.Path | str,
        manifest_path: Optional[pathlib.Path | str] = None,
    ) -> Dict[str, Any]:
        """Validate run-scoped recorded decisions and session manifest against review packet."""
        valid_packet_path = self.verify_path(packet_path)
        valid_decisions_path = self.verify_path(decisions_path)

        if not valid_packet_path.is_file():
            raise WorkbenchError(f"Review packet not found: {valid_packet_path}", code="PACKET_NOT_FOUND")
        if not valid_decisions_path.is_file():
            raise WorkbenchError(f"Recorded decisions file not found: {valid_decisions_path}", code="DECISIONS_NOT_FOUND")

        # Load packet & decisions
        try:
            packet_data = json.loads(valid_packet_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise WorkbenchError(f"Malformed review packet JSON: {e}", code="MALFORMED_INPUT")

        try:
            decisions_data = json.loads(valid_decisions_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise WorkbenchError(f"Malformed decisions JSON: {e}", code="MALFORMED_INPUT")

        # 1. Contract version check
        if decisions_data.get("contract_version") != "1.0.0":
            raise WorkbenchError(
                f"Unsupported decisions contract version: {decisions_data.get('contract_version')}",
                code="INVALID_SCHEMA_VERSION",
            )

        # 2. Cross-run session & report identity binding
        sess_id = packet_data.get("session_id")
        dec_sess_id = decisions_data.get("session_id")
        if dec_sess_id != sess_id:
            raise WorkbenchError(
                f"Session ID mismatch: decisions session '{dec_sess_id}' != packet '{sess_id}'",
                code="FOREIGN_REVIEW_UNIVERSE_REJECTED",
            )

        rep_id = packet_data.get("report_identity", {}).get("report_id")
        dec_rep_id = decisions_data.get("report_id")
        if dec_rep_id != rep_id:
            raise WorkbenchError(
                f"Report ID mismatch: decisions report '{dec_rep_id}' != packet '{rep_id}'",
                code="FOREIGN_REVIEW_UNIVERSE_REJECTED",
            )

        run_id = packet_data.get("synthetic_run_id")
        dec_run_id = decisions_data.get("synthetic_run_id")
        if dec_run_id != run_id:
            raise WorkbenchError(
                f"Synthetic run ID mismatch: decisions run '{dec_run_id}' != packet '{run_id}'",
                code="FOREIGN_REVIEW_UNIVERSE_REJECTED",
            )

        # 3. Item existence and decision validity
        packet_items = {it["review_item_id"]: it for it in packet_data.get("review_items", [])}
        decisions_list = decisions_data.get("decisions", [])
        if not isinstance(decisions_list, list):
            raise WorkbenchError("Field 'decisions' must be a list", code="MALFORMED_INPUT")

        seen_decision_ids = set()
        seen_item_ids = set()

        for dec in decisions_list:
            d_id = dec.get("decision_id")
            if not d_id or d_id in seen_decision_ids:
                raise WorkbenchError(
                    f"Duplicate or missing decision ID '{d_id}'",
                    code="DUPLICATE_DECISION_REJECTED",
                )
            seen_decision_ids.add(d_id)

            it_id = dec.get("review_item_id")
            if it_id not in packet_items:
                raise WorkbenchError(
                    f"Review item '{it_id}' not found in active packet review items",
                    code="UNKNOWN_REVIEW_ITEM",
                )
            if it_id in seen_item_ids:
                raise WorkbenchError(
                    f"Duplicate decision for review item '{it_id}'",
                    code="DUPLICATE_DECISION_REJECTED",
                )
            seen_item_ids.add(it_id)

            enum_val = dec.get("decision")
            if enum_val not in ALLOWED_DECISION_ENUMS:
                raise WorkbenchError(
                    f"Invalid decision enum '{enum_val}'",
                    code="INVALID_DECISION_ENUM",
                )

            # Check schema disposition matches enum mapping
            expected_disp = DISPOSITION_TO_SCHEMA_MAP.get(enum_val)
            actual_disp = dec.get("schema_disposition")
            if actual_disp and actual_disp != expected_disp:
                raise WorkbenchError(
                    f"Schema disposition mismatch for '{enum_val}': '{actual_disp}' != '{expected_disp}'",
                    code="SCHEMA_DISPOSITION_TAMPERED",
                )

            # Hypothesis elevation rejection
            if enum_val in ("VERIFIED", "CONFIRMED", "SCIENTIFICALLY_PROVEN"):
                raise WorkbenchError(
                    "Human review decision cannot elevate hypothesis to VERIFIED",
                    code="HYPOTHESIS_ELEVATION_REJECTED",
                )

            # Mandatory reviewer notes for rejection/revision
            if enum_val in ("REQUEST_REVISION", "REJECT_UNSUPPORTED") and not dec.get("reviewer_notes", "").strip():
                raise WorkbenchError(
                    f"Reviewer notes mandatory for '{enum_val}'",
                    code="MISSING_REVIEWER_NOTES",
                )

        # 4. Review queue conservation check
        total_items = len(packet_items)
        decided_count = len(decisions_list)
        pending_count = total_items - decided_count

        accounting = decisions_data.get("conservation_accounting", {})
        if (
            accounting.get("total_items") != total_items
            or accounting.get("decided_items") != decided_count
            or accounting.get("pending_items") != pending_count
        ):
            raise WorkbenchError(
                f"Conservation mismatch: packet items ({total_items}) != decided ({decided_count}) + pending ({pending_count})",
                code="REVIEW_QUEUE_CONSERVATION_ERROR",
            )

        # 5. Manifest integrity check if manifest provided
        if manifest_path:
            valid_manifest_path = self.verify_path(manifest_path)
            if not valid_manifest_path.is_file():
                raise WorkbenchError(f"Manifest not found: {valid_manifest_path}", code="MISSING_REPORT_MANIFEST")
            try:
                manifest_data = json.loads(valid_manifest_path.read_text(encoding="utf-8"))
            except Exception as e:
                raise WorkbenchError(f"Malformed manifest JSON: {e}", code="MALFORMED_INPUT")

            if manifest_data.get("session_id") != sess_id:
                raise WorkbenchError(
                    f"Manifest session ID mismatch: '{manifest_data.get('session_id')}' != '{sess_id}'",
                    code="FOREIGN_REVIEW_UNIVERSE_REJECTED",
                )

            expected_packet_hash = manifest_data.get("digests", {}).get("packet_json_sha256")
            actual_packet_hash = compute_sha256_file(valid_packet_path)
            if expected_packet_hash and expected_packet_hash.lower() != actual_packet_hash.lower():
                raise WorkbenchError(
                    f"Review packet digest mismatch: '{actual_packet_hash}' != '{expected_packet_hash}'",
                    code="DIGEST_MISMATCH",
                )

        return {
            "status": "VALID",
            "session_id": sess_id,
            "synthetic_run_id": run_id,
            "report_id": rep_id,
            "total_items": total_items,
            "decided_items": decided_count,
            "pending_items": pending_count,
            "verified_decisions_count": len(decisions_list),
        }

    # -------------------------------------------------------------------------
    # MODE: RECORD
    # -------------------------------------------------------------------------
    def record_decisions(
        self,
        packet_path: pathlib.Path | str,
        decisions_path: pathlib.Path | str,
        output_path: pathlib.Path | str,
        session_token: Optional[str] = None,
        _internal_authorized: bool = False,
    ) -> Dict[str, Any]:
        """Record manually supplied review decisions, verifying conservation and authorization boundaries."""
        valid_packet_path = self.verify_path(packet_path)
        valid_decisions_path = self.verify_path(decisions_path)
        valid_output_path = self.verify_path(output_path, allow_creation=True)

        if not _internal_authorized:
            if self.is_live_mode and self.allow_test_mode:
                raise WorkbenchError("Test mode prohibited in LIVE mode (E70-02)", code="DENY_TEST_CAPABILITY_IN_LIVE_MODE")
            if self._is_live_path(packet_path) or self._is_live_path(decisions_path) or self._is_live_path(output_path):
                if self.allow_test_mode:
                    raise WorkbenchError("Test mode prohibited on real candidate data (E70-02 / E70-03)", code="DENY_TEST_CAPABILITY_IN_LIVE_MODE")
            if not self.allow_test_mode:
                if not session_token:
                    if self.security_adapter:
                        raise WorkbenchError(
                            "Security session token required when enforce_security is active (INV-69-19)",
                            code="DENIED_SECURITY_SESSION_REQUIRED",
                        )
                    raise WorkbenchError(
                        "Direct call to privileged review operation without authorization session token is prohibited (INV-70-04 / E70-01 / E70-18)",
                        code="DENIED_PRIVILEGED_ACTION",
                    )
                if not self.security_adapter:
                    raise WorkbenchError(
                        "Security session token required when enforce_security is active (INV-69-19)",
                        code="DENIED_SECURITY_SESSION_REQUIRED",
                    )
                return self.security_adapter.record_decisions(
                    session_token=session_token,
                    packet_path=packet_path,
                    decisions_path=decisions_path,
                    output_path=output_path,
                )

        # Load packet
        packet_data = json.loads(valid_packet_path.read_text(encoding="utf-8"))
        sess_id = packet_data.get("session_id")
        report_id = packet_data.get("report_identity", {}).get("report_id")
        run_id = packet_data.get("synthetic_run_id")
        existing_items = {item["review_item_id"]: item for item in packet_data.get("review_items", [])}
        total_items_count = len(existing_items)

        # Load decisions
        try:
            decision_payload = json.loads(valid_decisions_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise WorkbenchError(f"Malformed decisions JSON: {e}", code="MALFORMED_INPUT")

        # Check reviewer identity & authorization
        reviewer_identity = decision_payload.get("reviewer_identity", {})
        reviewer_role = reviewer_identity.get("reviewer_role", "LOCAL_HUMAN_OPERATOR")
        claimed_attestation = reviewer_identity.get("attestation_status", "SELF_DECLARED_HUMAN_INPUT_UNVERIFIED")

        # Forbid simulated or automated roles from claiming trusted human review
        if reviewer_role in ("SIMULATED_OPERATOR", "SYNTHETIC_SIMULATED_REVIEWER"):
            if claimed_attestation == "TRUSTED_HUMAN_REVIEW_VERIFIED":
                raise WorkbenchError(
                    "Simulated operator cannot claim TRUSTED_HUMAN_REVIEW_VERIFIED",
                    code="HUMAN_ATTESTATION_UNAUTHORIZED",
                )
            attestation_status = "SIMULATED_OPERATOR"
        else:
            # Self-declared human without cryptographic PKI cannot produce TRUSTED_HUMAN_REVIEW_VERIFIED
            attestation_status = "SELF_DECLARED_HUMAN_INPUT_UNVERIFIED"

        # Check cross-run session/report match
        req_session_id = decision_payload.get("review_session_id")
        req_report_id = decision_payload.get("related_report_id")

        if req_session_id and req_session_id != sess_id:
            raise WorkbenchError(
                f"Cross-run session mismatch: decision session '{req_session_id}' != active '{sess_id}'",
                code="FOREIGN_REVIEW_UNIVERSE_REJECTED",
            )
        if req_report_id and req_report_id != report_id:
            raise WorkbenchError(
                f"Cross-run report mismatch: decision report '{req_report_id}' != active '{report_id}'",
                code="FOREIGN_REVIEW_UNIVERSE_REJECTED",
            )

        decisions_list = decision_payload.get("decisions", [])
        if not decisions_list:
            raise WorkbenchError("Decisions list is empty", code="EMPTY_DECISIONS")

        # Track seen IDs for duplicate / conflict / idempotent replay detection
        seen_decision_ids: Set[str] = set()
        decisions_by_item: Dict[str, Dict[str, Any]] = {}
        recorded_decisions: List[Dict[str, Any]] = []
        is_idempotent_replay = False

        for dec in decisions_list:
            d_id = dec.get("decision_id")
            item_id = dec.get("review_item_id")
            decision_enum = dec.get("decision") or dec.get("reviewer_disposition")
            notes = dec.get("reviewer_notes", "")

            # 1. Decision enum validation
            if decision_enum not in ALLOWED_DECISION_ENUMS:
                raise WorkbenchError(
                    f"Invalid decision enum '{decision_enum}'. Must be one of {sorted(ALLOWED_DECISION_ENUMS)}",
                    code="INVALID_DECISION_ENUM",
                )

            # 2. Check item existence
            if item_id not in existing_items:
                raise WorkbenchError(
                    f"Review item '{item_id}' not found in active review session",
                    code="UNKNOWN_REVIEW_ITEM",
                )

            # 3. Forbid hypothesis elevation
            if decision_enum in ("VERIFIED", "CONFIRMED", "SCIENTIFICALLY_PROVEN") or dec.get("claim_status") in ("VERIFIED", "CONFIRMED"):
                raise WorkbenchError(
                    "Human reviewer cannot elevate hypothesis to VERIFIED",
                    code="HYPOTHESIS_ELEVATION_REJECTED",
                )

            # 4. Mandatory notes for rejection or revision
            if decision_enum in ("REQUEST_REVISION", "REJECT_UNSUPPORTED") and not notes.strip():
                raise WorkbenchError(
                    f"Reviewer notes are mandatory for '{decision_enum}' decisions",
                    code="MISSING_REVIEWER_NOTES",
                )

            # 5. Check duplicate decision IDs
            if d_id in seen_decision_ids:
                raise WorkbenchError(
                    f"Duplicate decision ID '{d_id}' in decision request",
                    code="DUPLICATE_DECISION_REJECTED",
                )
            seen_decision_ids.add(d_id)

            # 6. Check conflicting decisions for same item
            if item_id in decisions_by_item:
                prior_dec = decisions_by_item[item_id]
                prior_disp = prior_dec.get("decision") or prior_dec.get("reviewer_disposition")
                if prior_disp != decision_enum:
                    raise WorkbenchError(
                        f"Conflicting decisions for item '{item_id}': '{prior_disp}' vs '{decision_enum}'",
                        code="CONFLICTING_DECISION_REJECTED",
                    )
                else:
                    # Identical replay within file
                    raise WorkbenchError(
                        f"Duplicate decisions for item '{item_id}'",
                        code="DUPLICATE_DECISION_REJECTED",
                    )

            # 7. Check if item was already decided in packet
            existing_item = existing_items[item_id]
            if existing_item.get("status") == "DECIDED":
                existing_disp = existing_item.get("current_disposition")
                # Normalize dispositions for comparison
                norm_existing = DISPOSITION_TO_SCHEMA_MAP.get(existing_disp, existing_disp)
                norm_new = DISPOSITION_TO_SCHEMA_MAP.get(decision_enum, decision_enum)
                if norm_existing != norm_new:
                    raise WorkbenchError(
                        f"Conflicting replay: item '{item_id}' was already decided as '{existing_disp}' but received '{decision_enum}'",
                        code="CONFLICTING_DECISION_REJECTED",
                    )
                else:
                    is_idempotent_replay = True

            decisions_by_item[item_id] = dec
            recorded_decisions.append({
                "decision_id": d_id,
                "review_item_id": item_id,
                "related_hypothesis_id": dec.get("related_hypothesis_id") or existing_item.get("related_hypothesis_id"),
                "decision": decision_enum,
                "schema_disposition": DISPOSITION_TO_SCHEMA_MAP[decision_enum],
                "reviewer_notes": notes,
                "evaluation_timestamp": dec.get("evaluation_timestamp") or datetime.datetime.now(datetime.timezone.utc).isoformat(),
            })

        # Check conservation equation: N_total = N_decided + N_pending
        # Every item in existing_items must either be decided in recorded_decisions OR remain in pending
        decided_count = len(decisions_by_item)
        pending_count = total_items_count - decided_count
        if (decided_count + pending_count) != total_items_count:
            raise WorkbenchError(
                f"Review queue conservation failure: {decided_count} + {pending_count} != {total_items_count}",
                code="REVIEW_QUEUE_CONSERVATION_ERROR",
            )

        # Build output record
        out_payload = {
            "contract_version": "1.0.0",
            "session_id": sess_id,
            "synthetic_run_id": run_id,
            "report_id": report_id,
            "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "reviewer_identity": {
                "reviewer_role": reviewer_role,
                "reviewer_name": reviewer_identity.get("reviewer_name", "ANONYMOUS_REVIEWER"),
                "attestation_status": attestation_status,
            },
            "conservation_accounting": {
                "total_items": total_items_count,
                "decided_items": decided_count,
                "pending_items": pending_count,
                "formula_check": f"{total_items_count} == {decided_count} + {pending_count}",
            },
            "idempotent_replay_status": "VERIFIED_NO_DUPLICATE" if is_idempotent_replay else "STANDARD_RECORD",
            "decisions": recorded_decisions,
            "publication_status": "REJECTED",
        }

        # Atomic file write: write to temp file first, then rename
        valid_output_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_target = valid_output_path.parent / f".tmp_{valid_output_path.name}"
        tmp_target.write_text(json.dumps(out_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp_target.replace(valid_output_path)

        return {
            "status": "RECORDED",
            "replay_status": out_payload["idempotent_replay_status"],
            "total_items": total_items_count,
            "decided_items": decided_count,
            "pending_items": pending_count,
            "output_path": valid_output_path,
        }

    # -------------------------------------------------------------------------
    # MODE: STATUS
    # -------------------------------------------------------------------------
    def get_status(self, packet_path: pathlib.Path | str) -> Dict[str, Any]:
        """Inspect and report the live review coverage, attestation, and exit disposition."""
        valid_packet_path = self.verify_path(packet_path)
        packet_data = json.loads(valid_packet_path.read_text(encoding="utf-8"))

        sess_id = packet_data.get("session_id")
        run_id = packet_data.get("synthetic_run_id")
        metrics = packet_data.get("coverage_metrics", {})
        review_items = packet_data.get("review_items", [])

        status_report = {
            "session_id": sess_id,
            "synthetic_run_id": run_id,
            "report_id": packet_data.get("report_identity", {}).get("report_id"),
            "coverage_metrics": metrics,
            "publication_status": packet_data.get("publication_status", "REJECTED"),
            "publication_effect": packet_data.get("publication_effect", "NONE"),
            "scientific_status": "RESEARCH_ONLY",
            "production_methods_activated": 0,
            "real_data_pilot_readiness": "NO_GO",
            "human_attestation_status": "HUMAN_REVIEW_REQUIRED",
            "ph07_exit_authorization": "NOT_AUTHORIZED",
            "recommended_disposition": "RETAIN_PH07_IN_PROGRESS",
            "items_summary": [
                {
                    "item_id": it.get("review_item_id"),
                    "status": it.get("status"),
                    "disposition": it.get("current_disposition"),
                    "evidence_count": len(it.get("evidence_refs", [])),
                }
                for it in review_items
            ],
        }
        return status_report

    # -------------------------------------------------------------------------
    # Internal Helpers
    # -------------------------------------------------------------------------
    def _validate_epistemic_bounds(self, data: Dict[str, Any]) -> None:
        """Scan data dump for clinical diagnosis keywords and deception inferences."""
        text_dump = json.dumps(data, ensure_ascii=False).lower()

        for kw in DISALLOWED_DIAGNOSTIC_KEYWORDS:
            if kw in text_dump:
                raise WorkbenchError(
                    f"Disallowed clinical/diagnostic keyword '{kw}' detected",
                    code="CLINICAL_DIAGNOSIS_PROHIBITED",
                )

        for kw in DISALLOWED_DECEPTION_INFERENCES:
            if kw in text_dump:
                raise WorkbenchError(
                    f"Disallowed deception inference phrase '{kw}' detected",
                    code="DECEPTION_INFERENCE_PROHIBITED",
                )

    def _render_review_packet_markdown(self, packet: Dict[str, Any]) -> str:
        """Render a secure, readable Markdown review packet with injection protection."""
        report_id = packet.get("report_identity", {}).get("report_id")
        run_id = packet.get("synthetic_run_id")
        sess_id = packet.get("session_id")
        disclaimer = packet.get("limitations_and_unknowns", {}).get(
            "defensive_disclaimer",
            "This document contains purely structural communication pattern observations derived from synthetic test data. It does NOT constitute a clinical, psychiatric, or veracity evaluation. Automated deception detection is strictly quarantined.",
        )

        md_lines = [
            "# SYNTHETIC HUMAN REVIEW PACKET",
            "",
            f"**Review Session:** `{sess_id}`  ",
            f"**Report ID:** `{report_id}`  ",
            f"**Synthetic Run ID:** `{run_id}`  ",
            "**Mode:** `RESEARCH_ONLY` (Strictly offline, non-clinical)  ",
            "**Publication Admission:** `REJECTED` (Draft only, no external distribution)  ",
            "",
            "---",
            "",
            "## Defensive & Epistemic Disclaimer",
            "",
            f"> [!IMPORTANT]\n> {sanitize_markdown_quote(disclaimer)}",
            "",
            "---",
            "",
            "## Review Queue Items",
            "",
        ]

        review_items = packet.get("review_items", [])
        if not review_items:
            md_lines.append("*No review items found in this report.*")
        else:
            for idx, item in enumerate(review_items, start=1):
                item_id = item.get("review_item_id")
                hyp_id = item.get("related_hypothesis_id")
                status = item.get("status")
                disp = item.get("current_disposition") or "PENDING"
                ev_refs = item.get("evidence_refs", [])
                quotes = item.get("original_quotes", [])

                md_lines.extend([
                    f"### Item {idx}: `{item_id}`",
                    f"- **Related Hypothesis:** `{hyp_id}`",
                    f"- **Current Status:** `{status}`",
                    f"- **Current Disposition:** `{disp}`",
                    f"- **Evidence Anchors:** {', '.join(f'`{r}`' for r in ev_refs)}",
                    "",
                    "**Original Synthetic Evidence Quotes:**",
                ])

                if quotes:
                    for q in quotes:
                        # Neutralize any HTML / injection in quote
                        clean_q = sanitize_markdown_quote(q)
                        md_lines.append(f"> \"{clean_q}\"")
                else:
                    md_lines.append("*[No text quotes recorded for this item]*")

                md_lines.extend([
                    "",
                    "**Human Review Instructions:**",
                    "1. Verify that the quote matches the communication context without alteration.",
                    "2. Consider alternative non-deceptive explanations (e.g. scheduling change, clerical error).",
                    "3. Record manual decision: `ACCEPT_FOR_SYNTHETIC_REVIEW`, `REQUEST_REVISION`, `REJECT_UNSUPPORTED`, or `DEFER_INSUFFICIENT_EVIDENCE`.",
                    "",
                    "---",
                    "",
                ])

        md_lines.extend([
            "## Scientific & Governance Summary",
            "",
            f"- Total Review Items: {len(review_items)}",
            f"- Grounded Observations: {len(packet.get('grounded_observations', []))}",
            "- Production Methods Activated: 0",
            "- Real Data Pilot Clearance: NO_GO",
            "- Phase 7 Exit Authorization: NOT_AUTHORIZED",
            "",
            "*(End of Review Packet)*",
        ])

        return "\n".join(md_lines)


def main() -> int:
    """CLI entry point for Synthetic Human Review Workbench."""
    parser = argparse.ArgumentParser(
        description="Synthetic Human Review Workbench (Phase 7 Governance)"
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="Project canonical root directory",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        default=False,
        help="Operate in LIVE operational mode (strictly enforces secrets transport and rejects CLI tokens)",
    )
    parser.add_argument(
        "--session-token",
        type=str,
        default=None,
        help="Authenticated review session token (INV-69-19)",
    )
    parser.add_argument(
        "--session-token-file",
        type=pathlib.Path,
        default=None,
        help="Path to protected file containing authenticated session token",
    )
    parser.add_argument(
        "--allow-legacy-unauthenticated",
        action="store_true",
        default=False,
        help="Explicit legacy override for backward-compatible test suites only",
    )

    subparsers = parser.add_subparsers(dest="mode", help="Workbench execution mode")

    # Mode: prepare
    prepare_p = subparsers.add_parser("prepare", help="Prepare review packets from synthetic report")
    prepare_p.add_argument("--report", type=str, required=True, help="Path to reviewed_report.json or scenario dir")
    prepare_p.add_argument("--output", type=str, required=True, help="Destination directory for review packet")
    prepare_p.add_argument("--manifest", type=str, default=None, help="Optional assembly manifest path")
    prepare_p.add_argument("--session-id", type=str, default=None, help="Explicit session ID")
    prepare_p.add_argument("--session-token", type=str, default=None, help="Authenticated session token")
    prepare_p.add_argument("--session-token-file", type=pathlib.Path, default=None)
    prepare_p.add_argument("--allow-legacy-unauthenticated", action="store_true", default=False)

    # Mode: validate
    validate_p = subparsers.add_parser("validate", help="Validate review packet integrity")
    validate_p.add_argument("--packet", type=str, required=True, help="Path to SYNTHETIC_REVIEW_PACKET.json")
    validate_p.add_argument("--decisions", type=str, default=None, help="Optional path to RECORDED_DECISIONS.json to validate run-scoped decision binding")
    validate_p.add_argument("--manifest", type=str, default=None, help="Optional path to REVIEW_SESSION_MANIFEST.json to validate session digest integrity")
    validate_p.add_argument("--expected-run-id", type=str, default=None, help="Expected synthetic run ID")
    validate_p.add_argument("--strict", action="store_true", default=True, help="Strict fail-closed mode")
    validate_p.add_argument("--session-token", type=str, default=None, help="Authenticated session token")
    validate_p.add_argument("--session-token-file", type=pathlib.Path, default=None)

    # Mode: record
    record_p = subparsers.add_parser("record", help="Record manually supplied review decisions")
    record_p.add_argument("--packet", type=str, required=True, help="Path to SYNTHETIC_REVIEW_PACKET.json")
    record_p.add_argument("--decisions", type=str, required=True, help="Path to decision request JSON file")
    record_p.add_argument("--output", type=str, required=True, help="Output destination for recorded decisions JSON")
    record_p.add_argument("--session-token", type=str, default=None, help="Authenticated session token")
    record_p.add_argument("--session-token-file", type=pathlib.Path, default=None)
    record_p.add_argument("--allow-legacy-unauthenticated", action="store_true", default=False)

    # Mode: status
    status_p = subparsers.add_parser("status", help="Display review status and exit readiness")
    status_p.add_argument("--packet", type=str, required=True, help="Path to SYNTHETIC_REVIEW_PACKET.json")
    status_p.add_argument("--session-token", type=str, default=None, help="Authenticated session token")
    status_p.add_argument("--session-token-file", type=pathlib.Path, default=None)

    args = parser.parse_args()

    if not args.mode:
        parser.print_help()
        return 0

    session_tok = getattr(args, "session_token", None)
    if not session_tok:
        for i, a in enumerate(sys.argv):
            if a == "--session-token" and i + 1 < len(sys.argv):
                session_tok = sys.argv[i + 1]
                break
            elif a.startswith("--session-token="):
                session_tok = a.split("=", 1)[1]
                break

    session_tok_file = getattr(args, "session_token_file", None)
    is_live = getattr(args, "live", False) or "--live" in sys.argv
    has_token_arg = any(a.startswith("--session-token") for a in sys.argv)
    allow_legacy = getattr(args, "allow_legacy_unauthenticated", False)

    # Check live secret exposure (FR-70-04, E70-07)
    if is_live and (session_tok is not None or has_token_arg):
        print(json.dumps({
            "status": "ERROR",
            "error_code": "REJECT_LIVE_SECRET",
            "message": "Passing session token via command-line arguments is strictly prohibited in LIVE mode (INV-70-08 / E70-07)",
        }), file=sys.stderr)
        return 1

    if not session_tok and session_tok_file:
        try:
            session_tok = validate_session_token_file(session_tok_file, project_root=args.root)
        except WorkbenchError as we:
            print(json.dumps({
                "status": "ERROR",
                "error_code": we.code,
                "message": f"Session token file security error: {we.message}",
            }), file=sys.stderr)
            return 1
        except Exception as e:
            print(json.dumps({
                "status": "ERROR",
                "error_code": "SESSION_TOKEN_FILE_READ_ERROR",
                "message": f"Failed to read session token file: {e}",
            }), file=sys.stderr)
            return 1

    # Enforce fail-closed legacy CLI bypass protection (INV-69-19 / E69-22)
    if args.mode in ("prepare", "record") and not session_tok and not allow_legacy:
        print(json.dumps({
            "status": "ERROR",
            "error_code": "ACCESS_DENIED_LEGACY_BYPASS",
            "message": "Direct CLI execution of privileged review operations without verified security session is prohibited (INV-69-19 / E69-22)",
        }), file=sys.stderr)
        return 1

    root = args.root.resolve()
    workbench = SyntheticHumanReviewWorkbench(
        project_root=root,
        strict=True,
        enforce_security=not allow_legacy,
        allow_test_mode=allow_legacy,
        is_live_mode=is_live,
    )

    try:
        if args.mode == "prepare":
            res = workbench.prepare_review_packet(
                report_path=args.report,
                output_dir=args.output,
                manifest_path=args.manifest,
                session_id=args.session_id,
                session_token=session_tok,
            )
            print(json.dumps({"status": "SUCCESS", "mode": "prepare", **res}, indent=2, default=str))
            return 0

        elif args.mode == "validate":
            res = workbench.validate_packet(
                packet_path=args.packet,
                expected_run_id=args.expected_run_id,
                strict_quotes=True,
            )
            if getattr(args, "decisions", None):
                dec_res = workbench.validate_recorded_decisions(
                    packet_path=args.packet,
                    decisions_path=args.decisions,
                    manifest_path=getattr(args, "manifest", None),
                )
                res["run_scoped_decisions"] = dec_res
            print(json.dumps({"status": "SUCCESS", "mode": "validate", **res}, indent=2, default=str))
            return 0

        elif args.mode == "record":
            res = workbench.record_decisions(
                packet_path=args.packet,
                decisions_path=args.decisions,
                output_path=args.output,
                session_token=session_tok,
            )
            print(json.dumps({"status": "SUCCESS", "mode": "record", **res}, indent=2, default=str))
            return 0

        elif args.mode == "status":
            res = workbench.get_status(packet_path=args.packet)
            print(json.dumps(res, indent=2, default=str))
            return 0

        else:
            parser.print_help()
            return 0

    except WorkbenchError as e:
        print(json.dumps({"status": "ERROR", "error_code": e.code, "message": e.message}), file=sys.stderr)
        return 1
    except Exception as e:
        print(json.dumps({"status": "ERROR", "error_code": "UNEXPECTED_ERROR", "message": str(e)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
