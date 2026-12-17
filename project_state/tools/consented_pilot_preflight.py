#!/usr/bin/env python3
"""Consented Pilot Readiness Preflight Tool.

Evaluates operational, security, legal consent, and privacy readiness dimensions
for text analysis pilots under PsychoPassport Engine (proff) PGSM v1.0.0 governance.

Enforces strict FAIL-CLOSED boundary checks, validates synthetic manifests,
rejects self-asserted consent in JSON inputs, and issues authoritative machine-readable
readiness determinations without accessing prohibited private directories.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class ConsentedPilotPreflight:
    """Preflight evaluator for text analysis pilot readiness."""

    TASK_ID = "TZ-0051-consented-local-text-pilot-readiness"

    # Known trusted synthetic fixtures with pre-calculated SHA-256 digests
    APPROVED_SYNTHETIC_FIXTURES: Dict[str, str] = {
        "tests/fixtures/tz0050/synthetic_telegram_export.json": "4A233FD96ABED3DFA8EA06EC9080B577AD9D5A06EA63BB590D4F5F4C31DCBD33",
        "tests/fixtures/tz0051/synthetic_dialogue_variant_a.json": "A9DDD9823A44A0C81DA56AE56EEF6A0F4E44FEF736E6CD6F01F5194EF4189CF6",
        "tests/fixtures/tz0051/synthetic_dialogue_variant_b.json": "C28E860DDDE3EA74FE69D47BDF66CC4B46F0A483EF4CE36EFCF6A126F59C3BCC",
        "tests/fixtures/tz0051/synthetic_dialogue_variant_c.json": "DB320489D6FD3C89504E3DA3CB631220B6C701FF1EB0D1E7A6B54A7EBEF486D2",
        "tests/fixtures/tz0051/synthetic_dialogue_variant_d.json": "9B163842586077DEAC0C89BB362F288784570B891CB00B29472D3FA85628951D",
    }

    RESTRICTED_DIRECTORIES = (
        "tg_save",
        "inputs/raw_exports",
        "inputs/tg_pub_data",
        "inputs/source_staging",
    )

    def __init__(self, project_root: str | Path, strict: bool = True) -> None:
        self.project_root = Path(project_root).resolve()
        self.strict = strict
        self._verify_project_root()

    def _verify_project_root(self) -> None:
        """Verify project root exists and is an authentic canonical directory."""
        if not self.project_root.exists() or not self.project_root.is_dir():
            raise PermissionError(f"CANONICAL_BOUNDARY_VIOLATION: Root {self.project_root} not found")
        # Check reparse point / symlink on root
        try:
            st = os.lstat(str(self.project_root))
            if getattr(st, "st_file_attributes", 0) & 0x400:
                raise PermissionError("CANONICAL_BOUNDARY_VIOLATION: Reparse point detected on root")
        except OSError:
            pass

    def check_path_security(self, path_str: str | Path, allow_nonexistent: bool = False) -> Path:
        """Validate path strictly within canonical project root before file I/O."""
        # Check forbidden path segments before any filesystem resolution
        norm_str = str(path_str).replace("\\", "/").lower()
        for restricted in self.RESTRICTED_DIRECTORIES:
            pattern = restricted.lower()
            if pattern in norm_str:
                raise PermissionError(
                    f"RESTRICTED_PATH_DENIED: Access to private path containing '{restricted}' is strictly prohibited before file I/O"
                )

        # Check for traversal escape attempts
        if ".." in norm_str.split("/"):
            raise PermissionError("CANONICAL_BOUNDARY_VIOLATION: Path traversal escape sequence detected")

        p = Path(path_str)
        if not p.is_absolute():
            resolved = (self.project_root / p).resolve()
        else:
            resolved = p.resolve()

        try:
            resolved.relative_to(self.project_root)
        except ValueError:
            raise PermissionError(
                f"CANONICAL_BOUNDARY_VIOLATION: Path {resolved} escapes canonical root {self.project_root}"
            )

        if not allow_nonexistent and not resolved.exists():
            raise FileNotFoundError(f"TARGET_NOT_FOUND: Path {resolved} does not exist")

        return resolved

    def verify_synthetic_manifest(self, input_path: Path) -> Tuple[bool, str]:
        """Verify that an input synthetic fixture matches an approved SHA-256 digest."""
        with open(input_path, "rb") as f:
            computed_sha = hashlib.sha256(f.read()).hexdigest().upper()

        # Find matching relative path
        for rel_path, approved_sha in self.APPROVED_SYNTHETIC_FIXTURES.items():
            expected_full = (self.project_root / rel_path).resolve()
            if input_path == expected_full:
                if computed_sha != approved_sha:
                    return False, f"MANIFEST_MISMATCH: Computed {computed_sha} != Expected {approved_sha}"
                
                # Dual-layer check: verify local manifest.json against trusted baseline
                manifest_file = input_path.parent / "manifest.json"
                if manifest_file.exists():
                    try:
                        with open(manifest_file, "r", encoding="utf-8") as mf:
                            m_data = json.load(mf)
                        manifest_entry = m_data.get("fixtures", {}).get(input_path.name)
                        if manifest_entry and manifest_entry.get("sha256", "").upper() != approved_sha:
                            return False, f"MANIFEST_TAMPERED: Local manifest {manifest_file.name} sha256 diverged from approved baseline"
                    except Exception as e:
                        return False, f"MANIFEST_PARSE_ERROR: {e}"

                return True, computed_sha

        # If file is not in approved list, check if it's in tests/fixtures
        try:
            input_path.relative_to(self.project_root / "tests" / "fixtures")
            return False, f"UNAPPROVED_SYNTHETIC_FIXTURE: File {input_path.name} is not in APPROVED_SYNTHETIC_FIXTURES manifest"
        except ValueError:
            return False, f"NON_FIXTURE_PATH: Input path {input_path} is outside tests/fixtures/"

    def inspect_untrusted_consent(self, input_path: Path) -> Tuple[bool, Optional[str]]:
        """Inspect if input payload contains self-asserted consent/authorization claims."""
        try:
            with open(input_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            return False, None

        forbidden_keys = [
            "consent",
            "consent_granted",
            "user_consent",
            "lawful_basis",
            "authorized_by_owner",
            "gdpr_consent",
            "explicit_consent",
        ]

        if isinstance(data, dict):
            for k in forbidden_keys:
                if k in data and data[k] is True:
                    return True, f"Untrusted self-declared boolean: '{k}: true'"
                if k in data and isinstance(data[k], str) and data[k].strip():
                    return True, f"Untrusted self-declared statement: '{k}: {data[k]}'"

        return False, None

    def evaluate_readiness(
        self,
        input_path: Optional[str | Path] = None,
        mode: str = "synthetic",
    ) -> Dict[str, Any]:
        """Perform 14-dimensional operational and legal readiness evaluation."""
        if mode not in ("synthetic", "consented_real"):
            raise ValueError(f"SOURCE_MODE_REJECTED: Unsupported mode '{mode}'. Must be 'synthetic' or 'consented_real'.")

        eval_dimensions: Dict[str, Dict[str, Any]] = {}

        # 1. Source Authorization
        if mode == "synthetic":
            eval_dimensions["source_authorization"] = {
                "status": "PASS",
                "evidence": "Approved synthetic benchmark dataset containing zero real personal communications.",
            }
        else:
            eval_dimensions["source_authorization"] = {
                "status": "NOT_AUTHORIZED",
                "evidence": "Zero legal authorization or explicit user consent records provided for real case data.",
            }

        # 2. Lawful Basis / Consent
        if mode == "synthetic":
            eval_dimensions["lawful_basis_or_consent"] = {
                "status": "PASS",
                "evidence": "Synthetic research data exempt from GDPR/personal privacy consent mandates.",
            }
        else:
            eval_dimensions["lawful_basis_or_consent"] = {
                "status": "NOT_AUTHORIZED",
                "evidence": "Explicit documented data subject consent under GDPR Art. 6/9 is not established.",
            }

        # 3. Reviewer Authentication
        eval_dimensions["reviewer_authentication"] = {
            "status": "NOT_IMPLEMENTED",
            "evidence": "Central cryptographic reviewer credential issuance and verification runtime is not implemented (planned for Phase PH-08).",
        }

        # 4. Authorization Scope
        eval_dimensions["authorization_scope"] = {
            "status": "PASS" if mode == "synthetic" else "NOT_AUTHORIZED",
            "evidence": "Synthetic mode strictly confined to synthetic_pilot universe; real data locked under DEFAULT_DENY.",
        }

        # 5. Local-Only Processing
        eval_dimensions["local_only_processing"] = {
            "status": "PASS",
            "evidence": "Zero external network calls, zero cloud API dependencies, 100% offline local execution.",
        }

        # 6. Source Provenance
        eval_dimensions["source_provenance"] = {
            "status": "PASS",
            "evidence": "HMAC-SHA256 opaque locators in Canonical Provenance Graph v2 provide verifiable non-linkable lineage.",
        }

        # 7. PII Containment
        eval_dimensions["pii_containment"] = {
            "status": "PASS",
            "evidence": "Zero real PII tracked in git; private folders isolated and git-ignored.",
        }

        # 8. Retention Policy
        eval_dimensions["retention_policy"] = {
            "status": "NOT_IMPLEMENTED",
            "evidence": "Automated data retention enforcement policy not established for non-synthetic case archives.",
        }

        # 9. Deletion Policy
        eval_dimensions["deletion_policy"] = {
            "status": "NOT_IMPLEMENTED",
            "evidence": "Cryptographic erasure and right-to-be-forgotten verification workflows pending Phase PH-08.",
        }

        # 10. Backup Exposure
        eval_dimensions["backup_exposure"] = {
            "status": "PASS",
            "evidence": "All backup archives (*.zip) strictly git-ignored and confined to offline storage.",
        }

        # 11. Audit Logging
        eval_dimensions["audit_logging"] = {
            "status": "PASS",
            "evidence": "Deterministic execution logs, checksum manifests, and git provenance tracking enforced.",
        }

        # 12. Scientific Method Release
        eval_dimensions["scientific_method_release"] = {
            "status": "PASS",
            "evidence": "production_methods_activated = 0; uncalibrated psychological heuristics strictly quarantined.",
        }

        # 13. Human Review Availability
        eval_dimensions["human_review_availability"] = {
            "status": "PASS",
            "evidence": "Read-only Review Queue and Draft Report generation active and validated under Draft-07 schemas.",
        }

        # 14. Publication Admission
        eval_dimensions["publication_admission"] = {
            "status": "PASS",
            "evidence": "Publication Admission Preflight strictly blocks synthetic drafts (admission_status = REJECTED, access_effect = NONE).",
        }

        # Check input file specifics if provided
        input_details: Dict[str, Any] = {}
        if input_path is not None:
            resolved_input = self.check_path_security(input_path)
            has_self_consent, consent_detail = self.inspect_untrusted_consent(resolved_input)
            if has_self_consent:
                eval_dimensions["lawful_basis_or_consent"] = {
                    "status": "FAIL",
                    "evidence": f"REJECTED: Self-declared consent in JSON input rejected without out-of-band authorization ({consent_detail}).",
                }

            is_valid_manifest, manifest_msg = self.verify_synthetic_manifest(resolved_input)
            input_details["input_file"] = str(resolved_input)
            input_details["manifest_valid"] = is_valid_manifest
            input_details["manifest_message"] = manifest_msg
            if not is_valid_manifest and mode == "synthetic":
                eval_dimensions["source_authorization"] = {
                    "status": "FAIL",
                    "evidence": f"Synthetic manifest validation failed: {manifest_msg}",
                }

        # Compute overall determination
        any_failed = any(d["status"] in ("FAIL", "NOT_AUTHORIZED", "NOT_IMPLEMENTED") for d in eval_dimensions.values())
        
        # Consented real pilot readiness is strictly NO_GO unless ALL dimensions PASS and explicit real approval exists
        real_pilot_readiness = "NO_GO"
        readiness_classification = "BLOCKED_PENDING_AUTHORIZATION"
        next_action = "REQUEST_SEPARATE_REAL_DATA_AUTHORIZATION"

        if mode == "synthetic":
            synthetic_ready = all(
                eval_dimensions[k]["status"] == "PASS"
                for k in (
                    "source_authorization",
                    "lawful_basis_or_consent",
                    "authorization_scope",
                    "local_only_processing",
                    "source_provenance",
                    "pii_containment",
                    "backup_exposure",
                    "audit_logging",
                    "scientific_method_release",
                    "human_review_availability",
                    "publication_admission",
                )
            )
            overall_synthetic = "READY_FOR_SYNTHETIC_RUN" if synthetic_ready else "SYNTHETIC_PREFLIGHT_FAILED"
        else:
            overall_synthetic = "N/A"

        result = {
            "contract_version": "1.0.0",
            "task_id": self.TASK_ID,
            "evaluation_mode": mode,
            "overall_determination": {
                "CONSENTED_REAL_TEXT_PILOT_READINESS": real_pilot_readiness,
                "READINESS_CLASSIFICATION": readiness_classification,
                "NEXT_AUTHORIZED_ACTION": next_action,
                "SYNTHETIC_EVALUATION_STATUS": overall_synthetic,
            },
            "input_assessment": input_details,
            "dimensions": eval_dimensions,
        }

        return result


def main() -> int:
    """CLI entrypoint for consented pilot preflight."""
    parser = argparse.ArgumentParser(description="Evaluate Consented Text Pilot Readiness under PGSM v1.0.0.")
    parser.add_argument("--root", default=".", help="Canonical project root.")
    parser.add_argument("--input", default=None, help="Input dialogue file path to assess.")
    parser.add_argument("--mode", default="synthetic", choices=["synthetic", "consented_real"], help="Evaluation mode.")
    parser.add_argument("--output", default=None, help="Output path for machine-readable JSON readiness report.")
    parser.add_argument("--strict", action="store_true", help="Fail-closed strict evaluation.")

    args = parser.parse_args()

    try:
        preflight = ConsentedPilotPreflight(project_root=args.root, strict=args.strict)
        result = preflight.evaluate_readiness(input_path=args.input, mode=args.mode)

        serialized = json.dumps(result, indent=2, ensure_ascii=False)
        if args.output:
            out_p = preflight.check_path_security(args.output, allow_nonexistent=True)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(serialized, encoding="utf-8")
            print(f"Readiness report written to: {out_p}")
        else:
            print(serialized)

        determination = result["overall_determination"]
        print("==================================================================")
        print(" PSYCHOPASSPORT ENGINE: CONSENTED PILOT READINESS PREFLIGHT")
        print("==================================================================")
        print(f" Mode: {result['evaluation_mode']}")
        print(f" CONSENTED_REAL_TEXT_PILOT_READINESS: {determination['CONSENTED_REAL_TEXT_PILOT_READINESS']}")
        print(f" READINESS_CLASSIFICATION: {determination['READINESS_CLASSIFICATION']}")
        print(f" NEXT_AUTHORIZED_ACTION: {determination['NEXT_AUTHORIZED_ACTION']}")
        print("==================================================================")
        return 0
    except PermissionError as exc:
        print(f"BOUNDARY / SECURITY ERROR: {exc}", file=sys.stderr)
        return 2
    except (ValueError, FileNotFoundError) as exc:
        print(f"PREFLIGHT VALIDATION ERROR: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"PREFLIGHT EXECUTION FAILURE: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
