# -*- coding: utf-8 -*-
"""Publication Admission Validator (Phase 7 Synthesis & Human Review Governance).

Read-only, fail-closed validator that evaluates synthetic report publication suites
to distinguish standard draft outputs (LOCAL_DRAFT_ONLY) from policy-governed releases
(POLICY_VERIFIED_LOCAL_SYNTHETIC) without performing data disclosure or executing review decisions.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


class PublicationAdmissionValidator:
    """Deterministic, read-only admission validator for published report suites."""

    CONTRACT_VERSION = "1.0.0"

    STANDARD_REQUIRED_FILES = {
        "draft_report.json",
        "review_queue.json",
        "validation.json",
        "manifest.json",
    }

    GOVERNED_REQUIRED_FILES = {
        "draft_report.json",
        "review_queue.json",
        "validation.json",
        "manifest.json",
        "publication_policy.json",
    }

    RESTRICTED_DIRECTORIES = {
        "tg_save",
        "inputs/raw_exports",
        "inputs/reference_library/originals",
    }

    def __init__(self, project_root: Optional[Path] = None) -> None:
        if project_root is None:
            self.project_root = Path(__file__).resolve().parent.parent.parent
        else:
            self.project_root = Path(project_root).resolve()

        self.report_schema_path = self.project_root / "specifications" / "schemas" / "report_draft.schema.json"
        self.review_queue_schema_path = self.project_root / "specifications" / "schemas" / "review_queue.schema.json"
        self.policy_schema_path = (
            self.project_root / "specifications" / "schemas" / "report_publication_policy.schema.json"
        )
        self.admission_result_schema_path = (
            self.project_root / "specifications" / "schemas" / "publication_admission_result.schema.json"
        )
        self.node_path = r"<LOCAL_PYTHON_RUNTIME> IDE\resources\app\node_modules"

    # =========================================================================
    # Read-Only Boundary Confinement & Symlink Defense
    # =========================================================================

    def _verify_boundary_confinement(self, target_dir: Path) -> List[str]:
        """Verify that target directory is strictly confined within canonical root and not in private folders.

        Hardened for Windows NTFS threat classes:
        - UNC paths (\\\\ or //)
        - Alternate Data Streams (colon beyond single-letter drive specifier)
        - Drive-relative paths (C:path without root slash)
        - Device / verbatim prefixes (\\\\?\\ or \\\\.\\)
        - Symbolic links (os.path.islink / Path.is_symlink)
        - NTFS junctions (os.path.isjunction / Path.is_junction)
        - Arbitrary reparse points (stat.FILE_ATTRIBUTE_REPARSE_POINT)
        - Relative path traversal (.. resolving outside project root)
        - Restricted / private folders (tg_save, inputs/raw_exports, etc.)
        """
        errors: List[str] = []
        path_str = str(target_dir)

        # 1. Lexical Path Syntax Inspection (pre-resolution)
        # 1a. Reject UNC, network share, and device/verbatim paths (\\\\ or //)
        if path_str.startswith(("\\\\", "//")):
            errors.append("WINDOWS_UNSAFE_PATH_SYNTAX_REJECTED")
            errors.append("CANONICAL_BOUNDARY_VIOLATION")
            return errors

        # 1b. Reject Alternate Data Streams (ADS) - any colon beyond drive index 1
        colon_idx = path_str.find(":")
        if colon_idx != -1:
            if colon_idx != 1 or not path_str[0].isalpha() or ":" in path_str[2:]:
                errors.append("WINDOWS_ALTERNATE_DATA_STREAM_REJECTED")
                errors.append("CANONICAL_BOUNDARY_VIOLATION")
                return errors

        # 1c. Reject Drive-Relative paths (e.g. C:sub\\dir where drive is set but root is empty)
        if target_dir.drive and not target_dir.root:
            errors.append("WINDOWS_DRIVE_RELATIVE_PATH_REJECTED")
            errors.append("CANONICAL_BOUNDARY_VIOLATION")
            return errors

        try:
            # 2. Reparse-Point / Junction / Symlink Inspection on target_dir itself
            is_link = os.path.islink(target_dir) or (hasattr(target_dir, "is_symlink") and target_dir.is_symlink())
            is_junc = (hasattr(os.path, "isjunction") and os.path.isjunction(target_dir)) or (
                hasattr(target_dir, "is_junction") and target_dir.is_junction()
            )
            is_reparse = False
            try:
                if target_dir.exists() or is_link or is_junc:
                    lstat_res = os.lstat(target_dir)
                    if hasattr(lstat_res, "st_file_attributes"):
                        is_reparse = bool(lstat_res.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
            except (PermissionError, OSError):
                errors.append("CANONICAL_BOUNDARY_VIOLATION")
                return errors
            except Exception:
                pass

            if is_link or is_junc or is_reparse:
                errors.append("SYMLINK_OR_JUNCTION_ESCAPE_REJECTED")
                if is_junc:
                    errors.append("WINDOWS_JUNCTION_DETECTED")
                if is_link:
                    errors.append("WINDOWS_SYMLINK_DETECTED")
                if is_reparse:
                    errors.append("WINDOWS_REPARSE_POINT_DETECTED")

            # 3. Ancestor Directory Traversal (verify no parent component is a junction/link)
            try:
                curr = target_dir.parent
                while curr != self.project_root and curr != curr.parent:
                    if os.path.islink(curr) or (hasattr(os.path, "isjunction") and os.path.isjunction(curr)):
                        errors.append("SYMLINK_OR_JUNCTION_ESCAPE_REJECTED")
                        break
                    curr = curr.parent
            except (PermissionError, OSError):
                errors.append("CANONICAL_BOUNDARY_VIOLATION")
                return errors
            except Exception:
                pass

            # 4. Canonical Boundary Confinement via resolve()
            resolved_target = target_dir.resolve(strict=False)
            resolved_root = self.project_root.resolve(strict=True)

            try:
                resolved_target.relative_to(resolved_root)
            except ValueError:
                errors.append("CANONICAL_BOUNDARY_VIOLATION")
                return errors

            # 5. Check for private/restricted directories
            rel_path_str = str(resolved_target.relative_to(resolved_root)).replace("\\", "/")
            for restricted in self.RESTRICTED_DIRECTORIES:
                if rel_path_str == restricted or rel_path_str.startswith(restricted + "/"):
                    errors.append("PRIVATE_DATA_BOUNDARY_VIOLATION")
                    break

        except Exception:
            errors.append("CANONICAL_BOUNDARY_VIOLATION")

        return errors

    # =========================================================================
    # Schema Validation Helpers (Offline Native Ajv)
    # =========================================================================

    def _validate_schema(self, instance_data: Dict[str, Any], schema_path: Path) -> Tuple[bool, List[str]]:
        """Validate JSON instance against Draft-07 schema using native Node.js Ajv engine."""
        if not schema_path.exists():
            return False, [f"Schema file not found: {schema_path}"]

        node_script = """
        const Ajv = require('ajv');
        const fs = require('fs');

        const schemaPath = process.argv[1];
        const instancePath = process.argv[2];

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
        """

        tmp_file = None
        try:
            temp_dir = self.project_root / "outputs" / "reports"
            temp_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=".json",
                dir=str(temp_dir),
                delete=False,
                encoding="utf-8",
            ) as f:
                json.dump(instance_data, f, ensure_ascii=False)
                tmp_file = Path(f.name)

            env = os.environ.copy()
            env["NODE_PATH"] = self.node_path

            proc = subprocess.run(
                ["node", "-e", node_script, str(schema_path), str(tmp_file)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True,
            )
            result = json.loads(proc.stdout.strip())
            return result["isValid"], result["errors"]
        except Exception as e:
            return False, [f"Ajv validation execution error: {str(e)}"]
        finally:
            if tmp_file and tmp_file.exists():
                try:
                    tmp_file.unlink()
                except OSError:
                    pass

    # =========================================================================
    # Core Read-Only Admission Evaluation
    # =========================================================================

    def validate_admission(self, output_dir: Path | str) -> Dict[str, Any]:
        """Perform deterministic read-only admission check on a report publication directory."""
        target_path = Path(output_dir)
        error_codes: List[str] = []

        manifest_integrity = "NOT_CHECKED"
        schema_integrity = "NOT_CHECKED"
        policy_integrity = "NOT_CHECKED"
        publication_mode = "UNKNOWN"
        report_ref: Optional[str] = None

        # Base fail-closed payload builder
        def _build_result(status: str) -> Dict[str, Any]:
            # Deduplicate error codes preserving order
            seen = set()
            dedup_errors = []
            for err in error_codes:
                if err not in seen:
                    dedup_errors.append(err)
                    seen.add(err)

            return {
                "contract_version": self.CONTRACT_VERSION,
                "admission_status": status,
                "publication_mode": publication_mode,
                "report_ref": report_ref,
                "manifest_integrity_status": manifest_integrity,
                "schema_integrity_status": schema_integrity,
                "policy_integrity_status": policy_integrity,
                "error_codes": dedup_errors,
                "access_effect": "NONE",
                "authorization_status": "NOT_VERIFIED",
                "report_status": "DRAFT",
                "review_status": "PENDING",
            }

        # 1. Boundary Confinement
        boundary_errors = self._verify_boundary_confinement(target_path)
        if boundary_errors:
            error_codes.extend(boundary_errors)
            manifest_integrity = "MISSING"
            schema_integrity = "VIOLATION"
            policy_integrity = "VIOLATION"
            return _build_result("REJECTED")

        # 2. Directory Existence Check
        if not target_path.exists() or not target_path.is_dir():
            error_codes.append("TARGET_DIRECTORY_NOT_FOUND")
            manifest_integrity = "MISSING"
            schema_integrity = "VIOLATION"
            policy_integrity = "VIOLATION"
            return _build_result("REJECTED")

        # 3. Check for symlinks or junctions within directory items
        try:
            for item in target_path.iterdir():
                is_item_link = item.is_symlink() or os.path.islink(item)
                is_item_junc = (hasattr(item, "is_junction") and item.is_junction()) or (
                    hasattr(os.path, "isjunction") and os.path.isjunction(item)
                )
                is_item_reparse = False
                try:
                    st = os.lstat(item)
                    if hasattr(st, "st_file_attributes"):
                        is_item_reparse = bool(st.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
                except (PermissionError, OSError):
                    error_codes.append("CANONICAL_BOUNDARY_VIOLATION")
                    manifest_integrity = "CORRUPTED"
                    return _build_result("REJECTED")
                except Exception:
                    pass

                if is_item_link or is_item_junc or is_item_reparse:
                    error_codes.append("SYMLINK_OR_JUNCTION_ESCAPE_REJECTED")
                    manifest_integrity = "CORRUPTED"
                    return _build_result("REJECTED")
        except (PermissionError, OSError):
            error_codes.append("CANONICAL_BOUNDARY_VIOLATION")
            manifest_integrity = "CORRUPTED"
            return _build_result("REJECTED")

        # 4. Inventory Artifacts & Determine Mode
        physical_files = {p.name for p in target_path.iterdir() if p.is_file()}

        has_policy = "publication_policy.json" in physical_files
        if has_policy:
            publication_mode = "POLICY_GOVERNED_LOCAL_SYNTHETIC"
            expected_files = self.GOVERNED_REQUIRED_FILES
        else:
            publication_mode = "STANDARD_SYNTHESIS_DRAFT"
            expected_files = self.STANDARD_REQUIRED_FILES

        # Missing required files
        missing_files = expected_files - physical_files
        if missing_files:
            error_codes.append("MISSING_REQUIRED_ARTIFACT")

        # Extraneous undeclared files
        extra_files = physical_files - expected_files
        if extra_files:
            error_codes.append("UNEXPECTED_EXTRA_ARTIFACT")

        if missing_files or extra_files:
            manifest_integrity = "MISSING" if "manifest.json" in missing_files else "CORRUPTED"
            schema_integrity = "VIOLATION"
            policy_integrity = "MISSING" if (has_policy and "publication_policy.json" in missing_files) else "VIOLATION"
            return _build_result("REJECTED")

        # 5. Manifest Parsing & Checksum Verification
        manifest_file = target_path / "manifest.json"
        try:
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
        except Exception:
            error_codes.append("MANIFEST_MALFORMED")
            manifest_integrity = "CORRUPTED"
            schema_integrity = "VIOLATION"
            policy_integrity = "VIOLATION"
            return _build_result("REJECTED")

        # Validate manifest structure
        if not isinstance(manifest_data, dict) or "file_checksums" not in manifest_data:
            error_codes.append("MANIFEST_MALFORMED")
            manifest_integrity = "CORRUPTED"
            return _build_result("REJECTED")

        checksums = manifest_data.get("file_checksums", {})
        expected_checksum_keys = set(expected_files) - {"manifest.json"}
        if set(checksums.keys()) != expected_checksum_keys:
            error_codes.append("MANIFEST_CHECKSUM_MISMATCH")
            manifest_integrity = "CORRUPTED"

        # Verify physical file checksums against manifest
        for fname, recorded_hash in checksums.items():
            fpath = target_path / fname
            if not fpath.exists():
                error_codes.append("MISSING_REQUIRED_ARTIFACT")
                manifest_integrity = "CORRUPTED"
                continue
            actual_hash = hashlib.sha256(fpath.read_bytes()).hexdigest().lower()
            if actual_hash != recorded_hash.lower():
                error_codes.append("MANIFEST_CHECKSUM_MISMATCH")
                manifest_integrity = "CORRUPTED"

        if manifest_integrity == "CORRUPTED" or "MANIFEST_CHECKSUM_MISMATCH" in error_codes:
            manifest_integrity = "CORRUPTED"
            schema_integrity = "VIOLATION"
            return _build_result("REJECTED")

        manifest_integrity = "VERIFIED"

        # 6. Parse and Validate Artifact Contents
        try:
            draft_report = json.loads((target_path / "draft_report.json").read_text(encoding="utf-8"))
            review_queue = json.loads((target_path / "review_queue.json").read_text(encoding="utf-8"))
            validation_rep = json.loads((target_path / "validation.json").read_text(encoding="utf-8"))
            pub_policy = (
                json.loads((target_path / "publication_policy.json").read_text(encoding="utf-8"))
                if has_policy
                else None
            )
        except Exception:
            error_codes.append("ARTIFACT_PARSING_FAILED")
            schema_integrity = "VIOLATION"
            return _build_result("REJECTED")

        report_ref = draft_report.get("report_id")

        # 7. Schema Version Verification
        if draft_report.get("contract_version") != "1.0.0":
            error_codes.append("UNSUPPORTED_CONTRACT_VERSION")
        if review_queue.get("contract_version") not in {"1.0.0", "1.1.0"}:
            error_codes.append("UNSUPPORTED_CONTRACT_VERSION")
        if pub_policy and pub_policy.get("contract_version") != "1.0.0":
            error_codes.append("UNSUPPORTED_CONTRACT_VERSION")

        # 8. Schema Draft-07 Compliance
        rep_valid, _ = self._validate_schema(draft_report, self.report_schema_path)
        if not rep_valid:
            error_codes.append("REPORT_DRAFT_SCHEMA_VIOLATION")

        rev_valid, _ = self._validate_schema(review_queue, self.review_queue_schema_path)
        if not rev_valid:
            error_codes.append("REVIEW_QUEUE_SCHEMA_VIOLATION")

        if pub_policy:
            pol_valid, _ = self._validate_schema(pub_policy, self.policy_schema_path)
            if not pol_valid:
                error_codes.append("PUBLICATION_POLICY_SCHEMA_VIOLATION")
                policy_integrity = "VIOLATION"
            else:
                # 9. Publication Policy Invariant Enforcement
                if (
                    pub_policy.get("publication_scope") != "LOCAL_SYNTHETIC"
                    or pub_policy.get("allowed_report_statuses") != ["DRAFT"]
                    or pub_policy.get("allowed_review_statuses") != ["PENDING"]
                    or pub_policy.get("allow_automated_approval") is not False
                    or pub_policy.get("allow_external_publication") is not False
                    or pub_policy.get("allow_human_decision_execution") is not False
                    or pub_policy.get("production_methods_activated") != 0
                ):
                    error_codes.append("POLICY_INVARIANT_VIOLATION")
                    policy_integrity = "VIOLATION"
                else:
                    policy_integrity = "VERIFIED"
        else:
            policy_integrity = "NOT_APPLICABLE"

        # 10. Cross-File Reference Consistency
        # report_id matches between draft, queue, and manifest
        queue_report_id = review_queue.get("related_report_id") or review_queue.get("report_id")
        if queue_report_id != report_ref or manifest_data.get("report_id") != report_ref:
            error_codes.append("CROSS_FILE_REFERENCE_MISMATCH")

        # queue_id matches between draft review_queue_ref, queue, and manifest
        expected_queue_id = review_queue.get("queue_id")
        if (
            draft_report.get("review_queue_ref", {}).get("queue_id") != expected_queue_id
            or manifest_data.get("queue_id") != expected_queue_id
        ):
            error_codes.append("CROSS_FILE_REFERENCE_MISMATCH")

        # source dataset ref matches
        draft_src = draft_report.get("source_dataset_ref", {})
        man_src = manifest_data.get("input_dataset_ref", {})
        if (
            draft_src.get("chat_id") != man_src.get("chat_id")
            or draft_src.get("source_hash") != man_src.get("source_hash")
        ):
            error_codes.append("CROSS_FILE_REFERENCE_MISMATCH")

        # If any validation errors accumulated
        if error_codes:
            schema_integrity = "VIOLATION"
            return _build_result("REJECTED")

        schema_integrity = "VERIFIED"

        # 11. Final Admission Decision
        if has_policy:
            admission_verdict = "POLICY_VERIFIED_LOCAL_SYNTHETIC"
        else:
            admission_verdict = "LOCAL_DRAFT_ONLY"

        return _build_result(admission_verdict)
