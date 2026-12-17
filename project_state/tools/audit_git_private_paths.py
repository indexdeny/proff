#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Git Private Path Classifier & Privacy Safety Audit Tool (TZ-0057).

Audits Git index, commit history, staging area, and documentation metadata
for accidental inclusion of private Telegram exports, credentials, and sensitive metadata.

Governed by PROF-TZ-0057.md, PGSM v1.0.0, ADR-0001, ADR-0017, and ADR-0020.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

# Patterns identifying private communications and raw case data
PROHIBITED_PREFIXES = (
    "tg_save/",
    "tg_saves/",
    "tg saves/",
    "inputs/tg_pub_data/",
    "inputs/tg pub data/",
    "cases/",
    "transcripts/",
)

PROHIBITED_SUBDIR_PREFIXES = (
    "/tg_save/",
    "/tg_saves/",
    "/tg saves/",
    "/inputs/tg_pub_data/",
    "/inputs/tg pub data/",
)

PROHIBITED_EXTENSIONS = (
    ".key",
    ".pem",
    ".pfx",
    ".p12",
)

ALLOWED_EXCEPTIONS = (
    "inputs/raw_exports/.gitkeep",
    "inputs/source_staging/.gitkeep",
)

# Known private sibling directory names discovered in historical audits
KNOWN_PRIVATE_SIBLING_NAMES = (
    "lena",
    "chatexport_",
)


def normalize_git_path(path_str: str) -> str:
    """Normalize path separators, strip leading slashes/dots, and convert to lower-case."""
    norm = path_str.replace("\\", "/").strip()
    while norm.startswith("./") or norm.startswith("/"):
        norm = norm.lstrip("./").lstrip("/")
    return norm


def is_prohibited_git_path(path_str: str) -> Tuple[bool, Optional[str]]:
    """Determine whether a Git path violates private data boundaries.
    
    Returns (is_prohibited, reason_code).
    """
    clean_path = path_str.replace("\\", "/").strip().lstrip("./").lstrip("/")
    lower_path = clean_path.lower()

    # 1. Check for path traversal or illegal characters
    if ".." in lower_path.split("/") or lower_path.startswith("//") or ":" in lower_path:
        return True, "PATH_TRAVERSAL_OR_ESCAPE_DETECTED"

    # 2. Check explicitly allowed exceptions
    for exc in ALLOWED_EXCEPTIONS:
        if lower_path == exc.lower():
            return False, None

    # 3. Check prohibited directory prefixes (root-level and nested)
    for prefix in PROHIBITED_PREFIXES:
        if lower_path.startswith(prefix) or lower_path == prefix.rstrip("/"):
            return True, f"PROHIBITED_DIRECTORY_PREFIX:{prefix.rstrip('/')}"

    for sub_prefix in PROHIBITED_SUBDIR_PREFIXES:
        if sub_prefix in lower_path:
            return True, f"NESTED_PROHIBITED_DIRECTORY:{sub_prefix.strip('/')}"

    # 4. Check inputs/raw_exports and inputs/source_staging contents
    if lower_path.startswith("inputs/raw_exports/") and not lower_path.endswith(".gitkeep"):
        return True, "PROHIBITED_RAW_EXPORTS_CONTENT"
    if lower_path.startswith("inputs/source_staging/") and not lower_path.endswith(".gitkeep"):
        return True, "PROHIBITED_SOURCE_STAGING_CONTENT"

    # 5. Check credentials and secret key files
    filename = lower_path.split("/")[-1]
    for ext in PROHIBITED_EXTENSIONS:
        if filename.endswith(ext):
            return True, f"PROHIBITED_KEY_EXTENSION:{ext}"

    if "credential" in filename or "secret" in filename:
        # Ignore source code files or tests mentioning credentials
        if not (lower_path.endswith(".py") or lower_path.endswith(".md") or lower_path.endswith(".json")):
            return True, "PROHIBITED_CREDENTIAL_FILENAME"

    # 6. Check for signed consent documents or identity documents
    if "consent" in filename or "signature" in filename or "passport" in filename:
        if filename.endswith((".pdf", ".png", ".jpg", ".jpeg", ".sig", ".p7s")):
            return True, "PROHIBITED_CONSENT_OR_IDENTITY_DOCUMENT"

    return False, None


class GitPrivatePathAuditor:
    """Evaluates Git repository state against private data isolation invariants."""

    def __init__(self, root: pathlib.Path, strict: bool = True):
        self.root = root.resolve()
        self.strict = strict

    def _run_git(self, args: List[str]) -> subprocess.CompletedProcess:
        """Run a git command in the canonical root without accessing network."""
        return subprocess.run(
            ["git"] + args,
            cwd=str(self.root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def scan_git_index(self) -> List[Dict[str, str]]:
        """Scan all paths currently tracked in the Git index."""
        proc = self._run_git(["ls-files", "-z"])
        if proc.returncode != 0:
            raise RuntimeError(f"git ls-files failed: {proc.stderr}")

        violations: List[Dict[str, str]] = []
        entries = proc.stdout.split("\0")
        for entry in entries:
            if not entry:
                continue
            is_proh, reason = is_prohibited_git_path(entry)
            if is_proh:
                violations.append({
                    "path_category": reason or "PROHIBITED",
                    "entry_type": "INDEX_ENTRY",
                })
        return violations

    def scan_git_staged(self) -> List[Dict[str, str]]:
        """Scan all paths currently staged in the Git index (diff --cached)."""
        proc = self._run_git(["diff", "--cached", "--name-only", "-z"])
        if proc.returncode != 0:
            raise RuntimeError(f"git diff --cached failed: {proc.stderr}")

        violations: List[Dict[str, str]] = []
        entries = proc.stdout.split("\0")
        for entry in entries:
            if not entry:
                continue
            is_proh, reason = is_prohibited_git_path(entry)
            if is_proh:
                violations.append({
                    "path_category": reason or "PROHIBITED",
                    "entry_type": "STAGED_ENTRY",
                })
        return violations

    def scan_git_history(self, ref_range: Optional[str] = None) -> List[Dict[str, Any]]:
        """Scan path metadata in reachable Git commits."""
        cmd = ["log", "--name-only", "--format=commit:%H"]
        if ref_range:
            cmd.append(ref_range)
        else:
            cmd.append("--all")

        proc = self._run_git(cmd)
        if proc.returncode != 0:
            raise RuntimeError(f"git log failed: {proc.stderr}")

        violations: List[Dict[str, Any]] = []
        current_commit: Optional[str] = None

        for line in proc.stdout.splitlines():
            clean = line.strip()
            if not clean:
                continue
            if clean.startswith("commit:"):
                current_commit = clean.split("commit:", 1)[1].strip()
                continue

            is_proh, reason = is_prohibited_git_path(clean)
            if is_proh:
                violations.append({
                    "commit_sha": current_commit or "UNKNOWN",
                    "path_category": reason or "PROHIBITED",
                    "entry_type": "HISTORY_ENTRY",
                })

        return violations

    def scan_documentation_metadata(self) -> List[Dict[str, str]]:
        """Scan tracked markdown documentation for sensitive private sibling names or signature commitments."""
        findings: List[Dict[str, str]] = []
        doc_paths = [
            self.root / "project_state/tasks/TZ-0056-jora-local-pilot-authorization-preflight/JORA_SOURCE_SCOPE_POLICY.md",
            self.root / "project_state/tasks/TZ-0056-jora-local-pilot-authorization-preflight/JORA_PILOT_OWNER_DECISION.md",
        ]

        for p in doc_paths:
            if not p.is_file():
                continue
            rel_name = str(p.relative_to(self.root)).replace("\\", "/")
            try:
                content = p.read_text(encoding="utf-8", errors="replace")
                # Check for sensitive sibling folder names
                for sibling in KNOWN_PRIVATE_SIBLING_NAMES:
                    if f"tg_saves/{sibling}" in content.lower():
                        findings.append({
                            "file": rel_name,
                            "finding_type": "EXPOSURE_ACTUAL_PRIVATE_SIBLING_NAME",
                            "severity": "CRITICAL",
                            "description": f"Contains actual private sibling path reference '{sibling}'",
                        })
                # Check for unsafe instruction to commit signed documents to Git
                if "committed to the repository" in content.lower() and "signature" in content.lower():
                    findings.append({
                        "file": rel_name,
                        "finding_type": "UNSAFE_CONSENT_COMMIT_INSTRUCTION",
                        "severity": "HIGH",
                        "description": "Instructs owner to commit physical signature/authorization documents to repository",
                    })
            except Exception as e:
                findings.append({
                    "file": rel_name,
                    "finding_type": "READ_ERROR",
                    "severity": "WARNING",
                    "description": str(e),
                })

        return findings

    def evaluate_privacy(
        self,
        scope: str = "all",
        expected_remote: str = "indexdeny/proff",
        ref_range: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Perform full repository privacy audit."""
        # 1. Repository Identity
        head_proc = self._run_git(["rev-parse", "HEAD"])
        current_head = head_proc.stdout.strip() if head_proc.returncode == 0 else "UNKNOWN"

        branch_proc = self._run_git(["branch", "--show-current"])
        current_branch = branch_proc.stdout.strip() if branch_proc.returncode == 0 else "UNKNOWN"

        remote_proc = self._run_git(["config", "--local", "--get", "remote.origin.url"])
        configured_origin = remote_proc.stdout.strip() if remote_proc.returncode == 0 and remote_proc.stdout.strip() else None

        remote_status = "NO_LOCAL_REMOTE_CONFIGURED"
        if configured_origin:
            if expected_remote in configured_origin:
                remote_status = "MATCH"
            else:
                remote_status = "REMOTE_IDENTITY_MISMATCH"

        hooks_proc = self._run_git(["config", "--local", "--get", "core.hooksPath"])
        configured_hooks_path = hooks_proc.stdout.strip() if hooks_proc.returncode == 0 and hooks_proc.stdout.strip() else None

        # 2. Execute Audits based on scope
        index_violations: List[Dict[str, str]] = []
        staged_violations: List[Dict[str, str]] = []
        history_violations: List[Dict[str, Any]] = []
        metadata_findings: List[Dict[str, str]] = []

        if scope in ("all", "index"):
            index_violations = self.scan_git_index()

        if scope in ("all", "staged"):
            staged_violations = self.scan_git_staged()

        if scope in ("all", "history", "push"):
            history_violations = self.scan_git_history(ref_range=ref_range)

        if scope in ("all", "metadata", "push"):
            metadata_findings = self.scan_documentation_metadata()

        # 3. Assess Ignore Policy Status
        probe_proc = self._run_git([
            "check-ignore", "-v", "--no-index", "--",
            "tg_saves/__synthetic_privacy_probe__.txt",
            "tg_save/__synthetic_privacy_probe__.txt",
        ])
        ignore_status = "ENFORCED" if probe_proc.returncode == 0 and "tg_saves/" in probe_proc.stdout else "INCOMPLETE"

        # 4. Check hook files
        pre_commit_hook = self.root / ".githooks" / "pre-commit"
        pre_push_hook = self.root / ".githooks" / "pre-push"
        hooks_installed = configured_hooks_path == ".githooks" and pre_commit_hook.is_file() and pre_push_hook.is_file()

        # 5. Formulate Open Blockers and Push Readiness Verdict
        open_blockers: List[str] = []

        if len(index_violations) > 0:
            open_blockers.append(f"BLK-GIT-01: Prohibited private paths currently tracked in Git index ({len(index_violations)})")
        if len(history_violations) > 0:
            open_blockers.append(f"BLK-GIT-02: Prohibited private paths present in reachable commit history ({len(history_violations)})")
        if len(metadata_findings) > 0:
            open_blockers.append(f"BLK-GIT-03: Sensitive private directory names or unsafe signature instructions in documentation ({len(metadata_findings)})")
        if len(staged_violations) > 0:
            open_blockers.append(f"BLK-GIT-04: Prohibited private paths currently staged for commit ({len(staged_violations)})")
        if ignore_status != "ENFORCED":
            open_blockers.append("BLK-GIT-05: Root .gitignore does not explicitly cover all private communication directories")
        if not hooks_installed:
            open_blockers.append("BLK-GIT-06: Local Git hooks not fully installed under core.hooksPath = .githooks")
        if remote_status != "MATCH":
            open_blockers.append(f"BLK-GIT-07: Remote identity unverified or not configured (status: {remote_status})")

        # Determine single operational verdict
        if len(index_violations) > 0 or len(staged_violations) > 0:
            readiness_verdict = "BLOCKED_PRIVATE_INDEX"
        elif len(history_violations) > 0:
            readiness_verdict = "BLOCKED_PRIVATE_HISTORY"
        elif len(metadata_findings) > 0:
            readiness_verdict = "BLOCKED_PRIVATE_METADATA"
        elif not hooks_installed:
            readiness_verdict = "BLOCKED_HOOKS_UNVERIFIED"
        elif remote_status != "MATCH":
            readiness_verdict = "BLOCKED_REMOTE_UNVERIFIED"
        elif len(open_blockers) > 0:
            readiness_verdict = "BLOCKED_SECURITY_INSUFFICIENT_EVIDENCE"
        else:
            readiness_verdict = "SAFE_FOR_STANDARD_PUSH"

        # Determine scope-specific exit reason and code according to FR-04 contract
        scope_exit_reason = "PASS"
        if scope == "index" and len(index_violations) > 0:
            scope_exit_reason = "BLOCKED_PRIVATE_INDEX"
        elif scope == "staged" and len(staged_violations) > 0:
            scope_exit_reason = "BLOCKED_PRIVATE_INDEX"
        elif scope == "history" and len(history_violations) > 0:
            scope_exit_reason = "BLOCKED_PRIVATE_HISTORY"
        elif scope == "metadata" and len(metadata_findings) > 0:
            scope_exit_reason = "BLOCKED_PRIVATE_METADATA"
        elif scope in ("all", "push"):
            scope_exit_reason = "PASS" if readiness_verdict == "SAFE_FOR_STANDARD_PUSH" else readiness_verdict

        exit_code = 0 if scope_exit_reason == "PASS" else 1

        return {
            "preflight_version": "1.0.0",
            "audited_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "scope": scope,
            "exit_code": exit_code,
            "exit_reason": scope_exit_reason,
            "repository_identity": {
                "canonical_root": str(self.root).replace("\\", "/"),
                "current_head": current_head,
                "current_branch": current_branch,
                "configured_origin_url": configured_origin,
                "expected_remote": expected_remote,
                "remote_identity_status": remote_status,
            },
            "ignore_policy_status": ignore_status,
            "prohibited_index_path_count": len(index_violations),
            "prohibited_history_path_count": len(history_violations),
            "prohibited_staged_path_count": len(staged_violations),
            "sensitive_metadata_finding_count": len(metadata_findings),
            "hooks_configuration": {
                "configured_hooks_path": configured_hooks_path,
                "pre_commit_hook_present": pre_commit_hook.is_file(),
                "pre_push_hook_present": pre_push_hook.is_file(),
                "hooks_fully_installed": hooks_installed,
            },
            "git_push_readiness": readiness_verdict,
            "open_blockers": open_blockers,
            "private_source_files_read": 0,
            "private_source_directory_enumerations": 0,
            "no_private_content_read_verified": True,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Git Private Path Classifier & Privacy Safety Audit Tool")
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path("."), help="Project root directory")
    parser.add_argument(
        "--scope",
        type=str,
        default="all",
        choices=["all", "index", "staged", "history", "metadata", "push"],
        help="Audit scope",
    )
    parser.add_argument("--strict", action="store_true", default=True, help="Strict fail-closed execution")
    parser.add_argument("--expected-remote", type=str, default="indexdeny/proff", help="Expected GitHub remote identity")
    parser.add_argument("--output", type=pathlib.Path, default=None, help="Output path for JSON audit results")

    args = parser.parse_args()
    root = args.root.resolve()

    try:
        auditor = GitPrivatePathAuditor(root=root, strict=args.strict)
        result = auditor.evaluate_privacy(
            scope=args.scope,
            expected_remote=args.expected_remote,
        )

        out_json = json.dumps(result, indent=2, ensure_ascii=False)
        print(out_json)

        if args.output:
            out_file = args.output.resolve()
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(out_json, encoding="utf-8")
            print(f"Privacy audit result written to {out_file}", file=sys.stderr)

        # In strict mode, if specific scope has violations, return code 1
        if args.scope == "index" and result["prohibited_index_path_count"] > 0:
            print("Index audit failed: prohibited paths in index", file=sys.stderr)
            return 1
        if args.scope == "staged" and result["prohibited_staged_path_count"] > 0:
            print("Staged audit failed: prohibited paths in staging", file=sys.stderr)
            return 1
        if args.scope == "history" and result["prohibited_history_path_count"] > 0:
            print("History audit failed: prohibited paths in commit history", file=sys.stderr)
            return 1
        if args.scope == "metadata" and result["sensitive_metadata_finding_count"] > 0:
            print("Metadata audit failed: sensitive metadata in documentation", file=sys.stderr)
            return 1
        if args.scope in ("all", "push") and result["git_push_readiness"] != "SAFE_FOR_STANDARD_PUSH":
            print(f"Push Safety Audit: {result['git_push_readiness']} ({len(result['open_blockers'])} blockers)", file=sys.stderr)
            return 1

        return 0

    except Exception as e:
        print(f"Audit Tool Error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
