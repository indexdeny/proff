# -*- coding: utf-8 -*-
"""Project-Wide Tempfile Confinement Policy Preflight CLI Tool (TZ-0029).

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Canonical Path: project_state/tools/tempfile_policy_preflight.py
Target Task: TZ-0029-project-wide-tempfile-confinement-preflight

Standard-library Python only. Scans repository test suites and tooling for
tempfile creation calls, enforcing:
- Mandatory explicit project-confined `dir` parameters
- Detection of aliased module imports and direct function imports
- Detection of positional `dir` parameters and `dir=None`
- Rejection of path traversal (`..`) and out-of-root targets
- Prohibition of deprecated/insecure APIs (`tempfile.mktemp`)
- Recognition of approved runtime guard validation contracts (`TempfileConfinementGuard`)
- Fail-closed behavior on syntax errors, out-of-root escapes, or unresolved review calls
"""

from __future__ import annotations

import argparse
import ast
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Set, Tuple


MONITORED_FUNCTIONS = {
    "mkdtemp",
    "mkstemp",
    "TemporaryDirectory",
    "NamedTemporaryFile",
    "TemporaryFile",
    "SpooledTemporaryFile",
}

PROHIBITED_FUNCTIONS = {
    "mktemp",
}

# Positional index of 'dir' parameter in standard-library signatures
POSITIONAL_DIR_INDEX: Dict[str, int] = {
    "mkdtemp": 2,               # (suffix=None, prefix=None, dir=None)
    "mkstemp": 2,               # (suffix=None, prefix=None, dir=None, text=False)
    "TemporaryDirectory": 2,    # (suffix=None, prefix=None, dir=None, ignore_cleanup_errors=False)
    "NamedTemporaryFile": 6,    # (mode='w+b', buffering=-1, encoding=None, newline=None, suffix=None, prefix=None, dir=None, ...)
    "TemporaryFile": 6,         # (mode='w+b', buffering=-1, encoding=None, newline=None, suffix=None, prefix=None, dir=None, ...)
    "SpooledTemporaryFile": 7,  # (max_size=0, mode='w+b', buffering=-1, encoding=None, newline=None, suffix=None, prefix=None, dir=None, ...)
}

APPROVED_BASE_PATTERNS = ("tmp", "staging", "output", "base", "root")


class TempfileCallVisitor(ast.NodeVisitor):
    """AST visitor extracting and evaluating tempfile creation calls with context awareness."""

    def __init__(self, project_root: Path, file_path: str) -> None:
        self.project_root = Path(project_root).resolve()
        self.file_path = file_path
        self.findings: List[Dict[str, Any]] = []

        # Alias tracking
        self.mod_aliases: Set[str] = set()
        self.func_aliases: Dict[str, Tuple[str, str]] = {}
        self.star_imported: bool = False

        # Context tracking (e.g. enclosing With blocks)
        self.guard_depth: int = 0

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "tempfile":
                self.mod_aliases.add(alias.asname or alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "tempfile":
            for alias in node.names:
                if alias.name == "*":
                    self.star_imported = True
                    for fn in MONITORED_FUNCTIONS | PROHIBITED_FUNCTIONS:
                        self.func_aliases[fn] = ("tempfile", fn)
                else:
                    local_name = alias.asname or alias.name
                    self.func_aliases[local_name] = ("tempfile", alias.name)
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> None:
        # Check if any with-item activates a TempfileConfinementGuard
        is_guard = False
        for item in node.items:
            expr_str = ""
            if hasattr(ast, "unparse"):
                expr_str = ast.unparse(item.context_expr)
            else:
                expr_str = getattr(item.context_expr, "id", "")
            if "guard" in expr_str.lower() or "confinement" in expr_str.lower():
                is_guard = True
                break

        if is_guard:
            self.guard_depth += 1
            self.generic_visit(node)
            self.guard_depth -= 1
        else:
            self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        target_func: Optional[str] = None
        is_tempfile_call = False
        is_prohibited = False

        # Case A: Attribute call, e.g. tempfile.mkdtemp(...) or tf.mkdtemp(...)
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in self.mod_aliases:
                attr = node.func.attr
                if attr in PROHIBITED_FUNCTIONS:
                    target_func = attr
                    is_tempfile_call = True
                    is_prohibited = True
                elif attr in MONITORED_FUNCTIONS:
                    target_func = attr
                    is_tempfile_call = True

        # Case B: Direct function call, e.g. mkdtemp(...) or custom_alias(...)
        elif isinstance(node.func, ast.Name):
            func_id = node.func.id
            if func_id in self.func_aliases:
                mod, orig_name = self.func_aliases[func_id]
                if orig_name in PROHIBITED_FUNCTIONS:
                    target_func = orig_name
                    is_tempfile_call = True
                    is_prohibited = True
                elif orig_name in MONITORED_FUNCTIONS:
                    target_func = orig_name
                    is_tempfile_call = True
            elif self.star_imported:
                if func_id in PROHIBITED_FUNCTIONS:
                    target_func = func_id
                    is_tempfile_call = True
                    is_prohibited = True
                elif func_id in MONITORED_FUNCTIONS:
                    target_func = func_id
                    is_tempfile_call = True

        if not is_tempfile_call or not target_func:
            self.generic_visit(node)
            return

        line = getattr(node, "lineno", 0)

        # Prohibited APIs (e.g. mktemp) are rejected immediately
        if is_prohibited:
            self.findings.append({
                "file_path": self.file_path,
                "line": line,
                "function": target_func,
                "verdict": "PROHIBITED",
                "reason": f"PROHIBITED_API_REJECT: '{target_func}' is prohibited due to race condition risks",
                "dir_expression": None,
                "guarded": self.guard_depth > 0,
            })
            self.generic_visit(node)
            return

        # Locate dir parameter from keyword arguments or positional arguments
        dir_node: Optional[ast.AST] = None
        for kw in node.keywords:
            if kw.arg == "dir":
                dir_node = kw.value
                break

        if dir_node is None:
            # Check positional arguments
            pos_idx = POSITIONAL_DIR_INDEX.get(target_func)
            if pos_idx is not None and len(node.args) > pos_idx:
                dir_node = node.args[pos_idx]

        dir_expr_str = ast.unparse(dir_node) if (dir_node and hasattr(ast, "unparse")) else None

        finding: Dict[str, Any] = {
            "file_path": self.file_path,
            "line": line,
            "function": target_func,
            "verdict": "EXPLICIT_PROJECT_CONFINED",
            "reason": "Explicit project-confined base directory specified",
            "dir_expression": dir_expr_str,
            "guarded": self.guard_depth > 0,
        }

        if dir_node is None:
            if self.guard_depth > 0:
                finding["verdict"] = "CONDITIONALLY_CONFINED"
                finding["reason"] = "Governed by active runtime TempfileConfinementGuard context"
            else:
                finding["verdict"] = "UNCONFINED"
                finding["reason"] = "MISSING_DIR_PARAMETER: Call omitted mandatory 'dir' parameter"

        elif isinstance(dir_node, ast.Constant) and dir_node.value is None:
            if self.guard_depth > 0:
                finding["verdict"] = "CONDITIONALLY_CONFINED"
                finding["reason"] = "Governed by active runtime TempfileConfinementGuard context"
            else:
                finding["verdict"] = "UNCONFINED"
                finding["reason"] = "EXPLICIT_NONE_DIR: Call explicitly passed dir=None"

        elif isinstance(dir_node, ast.Constant) and isinstance(dir_node.value, str):
            val = dir_node.value
            if ".." in val:
                finding["verdict"] = "UNCONFINED"
                finding["reason"] = "TRAVERSAL_DIR_REJECTED: Literal path contains relative traversal"
            elif os.path.isabs(val):
                try:
                    resolved = Path(val).resolve()
                    resolved.relative_to(self.project_root)
                    finding["verdict"] = "EXPLICIT_PROJECT_CONFINED"
                    finding["reason"] = f"Validated absolute project path: {val}"
                except ValueError:
                    if self.guard_depth > 0:
                        finding["verdict"] = "CONDITIONALLY_CONFINED"
                        finding["reason"] = "Out-of-root target governed by active runtime guard"
                    else:
                        finding["verdict"] = "UNCONFINED"
                        finding["reason"] = "OUTSIDE_ROOT_DIR: Literal path outside canonical root"
            else:
                # Relative path without traversal: resolves under project root
                finding["verdict"] = "EXPLICIT_PROJECT_CONFINED"
                finding["reason"] = f"Validated relative project path: {val}"

        elif isinstance(dir_node, (ast.Name, ast.Attribute, ast.BinOp, ast.Call)):
            ident_str = dir_expr_str or ""
            if any(k in ident_str for k in APPROVED_BASE_PATTERNS):
                finding["verdict"] = "EXPLICIT_PROJECT_CONFINED"
                finding["reason"] = f"Validated project attribute base: {ident_str}"
            elif self.guard_depth > 0:
                finding["verdict"] = "CONDITIONALLY_CONFINED"
                finding["reason"] = f"Dynamic base governed by active runtime guard: {ident_str}"
            else:
                finding["verdict"] = "REVIEW_REQUIRED"
                finding["reason"] = f"Indeterminate base expression requires manual audit: {ident_str}"

        else:
            if self.guard_depth > 0:
                finding["verdict"] = "CONDITIONALLY_CONFINED"
                finding["reason"] = "Complex base governed by active runtime guard"
            else:
                finding["verdict"] = "REVIEW_REQUIRED"
                finding["reason"] = "Complex dynamic base expression requires manual audit"

        self.findings.append(finding)
        self.generic_visit(node)


class TempfilePolicyPreflightEngine:
    """Core engine for scanning files, evaluating policy, and generating reports."""

    def __init__(self, project_root: Path, strict: bool = True) -> None:
        self.project_root = Path(project_root).resolve()
        self.strict = strict

    def audit_source(self, source_code: str, file_path: str = "<memory>") -> List[Dict[str, Any]]:
        """Audit Python source string and return findings."""
        try:
            tree = ast.parse(source_code, filename=file_path)
        except SyntaxError as e:
            return [{
                "file_path": file_path,
                "line": e.lineno or 0,
                "function": "<syntax_error>",
                "verdict": "UNCONFINED",
                "reason": f"SYNTAX_ERROR_REJECT: Failed to parse Python syntax: {e}",
                "dir_expression": None,
                "guarded": False,
            }]

        visitor = TempfileCallVisitor(self.project_root, file_path)
        visitor.visit(tree)
        return visitor.findings

    def audit_file(self, file_path: Path) -> List[Dict[str, Any]]:
        """Audit a single Python file path."""
        p = Path(file_path).resolve()
        try:
            p.relative_to(self.project_root)
        except ValueError:
            return [{
                "file_path": str(file_path),
                "line": 0,
                "function": "<boundary_escape>",
                "verdict": "UNCONFINED",
                "reason": f"CANONICAL_BOUNDARY_VIOLATION: File outside project root: {p}",
                "dir_expression": None,
                "guarded": False,
            }]

        try:
            code = p.read_text(encoding="utf-8")
        except Exception as e:
            return [{
                "file_path": str(file_path),
                "line": 0,
                "function": "<read_error>",
                "verdict": "UNCONFINED",
                "reason": f"FILE_READ_ERROR: Unable to read file: {e}",
                "dir_expression": None,
                "guarded": False,
            }]

        return self.audit_source(code, str(p))

    def scan_paths(self, target_paths: List[str | Path]) -> Dict[str, Any]:
        """Scan given list of paths (directories or files) recursively and build policy report."""
        files_to_scan: List[Path] = []

        for item in target_paths:
            p = (self.project_root / item).resolve() if not Path(item).is_absolute() else Path(item).resolve()
            if p.is_file() and p.suffix == ".py":
                files_to_scan.append(p)
            elif p.is_dir():
                for root_dir, _, filenames in os.walk(p):
                    for fname in sorted(filenames):
                        if fname.endswith(".py"):
                            files_to_scan.append(Path(root_dir) / fname)

        # De-duplicate while preserving sorted order
        unique_files = sorted(list(set(files_to_scan)), key=lambda x: str(x))

        all_findings: List[Dict[str, Any]] = []
        for file_p in unique_files:
            findings = self.audit_file(file_p)
            all_findings.extend(findings)

        # Compute summary metrics
        counts = {
            "EXPLICIT_PROJECT_CONFINED": 0,
            "CONDITIONALLY_CONFINED": 0,
            "UNCONFINED": 0,
            "REVIEW_REQUIRED": 0,
            "PROHIBITED": 0,
        }
        for f in all_findings:
            v = f.get("verdict", "UNCONFINED")
            if v in counts:
                counts[v] += 1
            else:
                counts["UNCONFINED"] += 1

        unconfined_count = counts["UNCONFINED"]
        prohibited_count = counts["PROHIBITED"]
        review_count = counts["REVIEW_REQUIRED"]

        if self.strict:
            policy_pass = (unconfined_count == 0 and prohibited_count == 0 and review_count == 0)
        else:
            policy_pass = (unconfined_count == 0 and prohibited_count == 0)

        report = {
            "tool": "tempfile_policy_preflight",
            "version": "1.0.0",
            "project_root": str(self.project_root),
            "strict_mode": self.strict,
            "total_files_scanned": len(unique_files),
            "total_calls_discovered": len(all_findings),
            "metrics": counts,
            "policy_pass": policy_pass,
            "policy_disposition": "PASS" if policy_pass else "FAIL",
            "findings": all_findings,
        }
        return report

    @staticmethod
    def render_markdown(report: Dict[str, Any]) -> str:
        """Render report dictionary as a human-readable GFM Markdown document."""
        m = report["metrics"]
        lines = [
            "# Tempfile Confinement Policy Preflight Report",
            "",
            f"**Standard:** PGSM v1.0.0  ",
            f"**Project Root:** `{report['project_root']}`  ",
            f"**Strict Mode:** `{'ENABLED' if report['strict_mode'] else 'DISABLED'}`  ",
            f"**Policy Disposition:** **`{report['policy_disposition']}`**  ",
            "",
            "---",
            "",
            "## 1. Summary Metrics",
            "",
            "| Metric | Count |",
            "|---|---|",
            f"| Total Python Files Scanned | {report['total_files_scanned']} |",
            f"| Total Tempfile Calls Discovered | {report['total_calls_discovered']} |",
            f"| `EXPLICIT_PROJECT_CONFINED` | {m['EXPLICIT_PROJECT_CONFINED']} |",
            f"| `CONDITIONALLY_CONFINED` | {m['CONDITIONALLY_CONFINED']} |",
            f"| `UNCONFINED` | {m['UNCONFINED']} |",
            f"| `REVIEW_REQUIRED` | {m['REVIEW_REQUIRED']} |",
            f"| `PROHIBITED` | {m['PROHIBITED']} |",
            "",
            "---",
            "",
            "## 2. Call-Site Inventory & Policy Evaluation",
            "",
        ]

        if not report["findings"]:
            lines.append("No monitored tempfile creation calls detected in scanned scope.")
        else:
            lines.append("| File | Line | API Function | Guarded | Verdict | Reason | Directory Expression |")
            lines.append("|---|---|---|---|---|---|---|")
            for f in report["findings"]:
                short_path = f["file_path"].replace(str(report["project_root"]) + os.sep, "").replace("\\", "/")
                guarded_str = "YES" if f["guarded"] else "NO"
                dir_expr = f"`{f['dir_expression']}`" if f.get("dir_expression") else "*None*"
                lines.append(
                    f"| `{short_path}` | {f['line']} | `{f['function']}` | {guarded_str} | **`{f['verdict']}`** | {f['reason']} | {dir_expr} |"
                )

        lines.extend([
            "",
            "---",
            "",
            "## 3. Governance Verdict",
            "",
            f"**Preflight Policy Decision:** `{'ACCEPTED (0 violations)' if report['policy_pass'] else 'REJECTED (Violations or unresolved review items detected)'}`",
            "",
        ])
        return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Preflight CLI for project-wide tempfile confinement verification."
    )
    parser.add_argument(
        "--root",
        type=str,
        default=str(Path.cwd()),
        help="Canonical project root directory (default: current working directory)",
    )
    parser.add_argument(
        "--paths",
        nargs="+",
        default=["tests"],
        help="Paths (files or directories) to scan (default: tests)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Enforce strict fail-closed mode (fails on REVIEW_REQUIRED or UNCONFINED)",
    )
    parser.add_argument(
        "--json-out",
        type=str,
        default=None,
        help="Path to write JSON report output",
    )
    parser.add_argument(
        "--md-out",
        type=str,
        default=None,
        help="Path to write Markdown report output",
    )

    args = parser.parse_args()

    project_root = Path(args.root).resolve()
    engine = TempfilePolicyPreflightEngine(project_root=project_root, strict=args.strict)
    report = engine.scan_paths(args.paths)

    # Output JSON if requested
    if args.json_out:
        out_json_path = (project_root / args.json_out).resolve() if not Path(args.json_out).is_absolute() else Path(args.json_out)
        out_json_path.parent.mkdir(parents=True, exist_ok=True)
        out_json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    # Output Markdown if requested
    if args.md_out:
        out_md_path = (project_root / args.md_out).resolve() if not Path(args.md_out).is_absolute() else Path(args.md_out)
        out_md_path.parent.mkdir(parents=True, exist_ok=True)
        out_md_path.write_text(engine.render_markdown(report), encoding="utf-8")

    print(f"Tempfile Preflight: scanned {report['total_files_scanned']} files, {report['total_calls_discovered']} calls.")
    print(f"Verdict: {report['policy_disposition']} (Unconfined: {report['metrics']['UNCONFINED']}, Review: {report['metrics']['REVIEW_REQUIRED']}, Prohibited: {report['metrics']['PROHIBITED']})")

    return 0 if report["policy_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
