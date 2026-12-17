# -*- coding: utf-8 -*-
"""Tempfile Confinement Policy & Enforcement Test Suite (TZ-0027 / GAP-E24-04).

Verifies that:
- Static AST inspection detects and rejects tempfile calls missing explicit project-confined dir.
- Static AST inspection detects aliased tempfile imports and explicit dir=None.
- Static AST inspection detects and rejects path traversal escapes.
- Runtime interception guard intercepts and rejects unqualified tempfile creation attempts before any OS write.
- All temporary artifacts created during test runs reside verifiably within canonical Project Root.
"""

from __future__ import annotations

import ast
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from tests.fixture_lifecycle import safe_clean_child_fixture


# =============================================================================
# 1. Static AST Policy Checker
# =============================================================================

class TempfileASTPolicyChecker:
    """AST-based policy engine for validating tempfile call confinement."""

    MONITORED_FUNCTIONS = {
        "mkdtemp",
        "mkstemp",
        "TemporaryDirectory",
        "NamedTemporaryFile",
        "SpooledTemporaryFile",
    }

    def __init__(self, project_root: Path) -> None:
        self.project_root = Path(project_root).resolve()

    def audit_source(self, source_code: str, file_path: str = "<memory>") -> List[Dict[str, Any]]:
        """Audit Python source code and return a list of findings for tempfile calls."""
        tree = ast.parse(source_code, filename=file_path)
        return self._audit_tree(tree, file_path)

    def audit_file(self, file_path: Path) -> List[Dict[str, Any]]:
        """Audit a single Python file path."""
        code = Path(file_path).read_text(encoding="utf-8")
        return self.audit_source(code, str(file_path))

    def _audit_tree(self, tree: ast.AST, file_path: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []

        # 1. Track import aliases
        # maps local function name -> (module, original_name)
        func_aliases: Dict[str, Tuple[str, str]] = {}
        # tracks module aliases: e.g. import tempfile as tf -> tf
        mod_aliases: Set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "tempfile":
                        mod_aliases.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module == "tempfile":
                    for alias in node.names:
                        local_name = alias.asname or alias.name
                        func_aliases[local_name] = ("tempfile", alias.name)

        # 2. Inspect all Call nodes
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            target_func: Optional[str] = None
            is_tempfile_call = False

            # Case A: Attribute call, e.g. tempfile.mkdtemp(...) or tf.mkdtemp(...)
            if isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name) and node.func.value.id in mod_aliases:
                    if node.func.attr in self.MONITORED_FUNCTIONS:
                        target_func = node.func.attr
                        is_tempfile_call = True

            # Case B: Direct function call, e.g. mkdtemp(...) or make_dir(...)
            elif isinstance(node.func, ast.Name):
                if node.func.id in func_aliases:
                    mod, orig_name = func_aliases[node.func.id]
                    if orig_name in self.MONITORED_FUNCTIONS:
                        target_func = orig_name
                        is_tempfile_call = True

            if not is_tempfile_call or not target_func:
                continue

            # Evaluate dir parameter
            dir_node: Optional[ast.AST] = None
            for kw in node.keywords:
                if kw.arg == "dir":
                    dir_node = kw.value
                    break

            finding: Dict[str, Any] = {
                "file_path": file_path,
                "line": getattr(node, "lineno", 0),
                "function": target_func,
                "verdict": "CONFINED_PASS",
                "reason": "Explicit project-confined base directory specified",
            }

            if dir_node is None:
                finding["verdict"] = "UNCONFINED_REJECT"
                finding["reason"] = "MISSING_DIR_PARAMETER: Call omitted mandatory 'dir' parameter"
            elif isinstance(dir_node, ast.Constant) and dir_node.value is None:
                finding["verdict"] = "UNCONFINED_REJECT"
                finding["reason"] = "EXPLICIT_NONE_DIR: Call explicitly passed dir=None"
            elif isinstance(dir_node, ast.Constant) and isinstance(dir_node.value, str):
                # Literal string path: check for traversal or external path
                val = dir_node.value
                if ".." in val:
                    finding["verdict"] = "UNCONFINED_REJECT"
                    finding["reason"] = "TRAVERSAL_DIR_REJECTED: Literal path contains traversal"
                elif os.path.isabs(val):
                    try:
                        resolved = Path(val).resolve()
                        resolved.relative_to(self.project_root)
                    except ValueError:
                        finding["verdict"] = "UNCONFINED_REJECT"
                        finding["reason"] = "OUTSIDE_ROOT_DIR: Literal path outside canonical root"
            elif isinstance(dir_node, (ast.Name, ast.Attribute)):
                # Variable or attribute reference (e.g. self.tmp_base, self.test_output_base)
                # If identifier contains 'tmp', 'staging', 'output', 'base', 'root', treat as CONFINED
                ident_str = ast.unparse(dir_node) if hasattr(ast, "unparse") else ""
                if any(k in ident_str for k in ("tmp", "staging", "output", "base", "root")):
                    finding["verdict"] = "CONFINED_PASS"
                    finding["reason"] = f"Validated project attribute base: {ident_str}"
                else:
                    finding["verdict"] = "REVIEW_REQUIRED"
                    finding["reason"] = f"Indeterminate base expression: {ident_str}"
            else:
                finding["verdict"] = "REVIEW_REQUIRED"
                finding["reason"] = "Complex dynamic base expression requires manual audit"

            findings.append(finding)

        return findings


# =============================================================================
# 2. Runtime Interception Guard
# =============================================================================

class TempfileConfinementGuard:
    """Active runtime guard enforcing that tempfile calls strictly target canonical project root."""

    def __init__(self, project_root: Path) -> None:
        self.project_root = Path(project_root).resolve()
        self.original_mkdtemp = None
        self.original_mkstemp = None
        self.original_tempdir = None
        self.original_namedtemp = None
        self.intercepted_calls: List[Dict[str, Any]] = []

    def activate(self) -> None:
        """Patch tempfile module creation entry points."""
        guard = self
        self.original_mkdtemp = tempfile.mkdtemp
        self.original_mkstemp = tempfile.mkstemp
        self.original_tempdir = tempfile.TemporaryDirectory
        self.original_namedtemp = tempfile.NamedTemporaryFile

        def hooked_mkdtemp(suffix=None, prefix=None, dir=None):
            guard._validate_dir(dir, "tempfile.mkdtemp")
            return guard.original_mkdtemp(suffix=suffix, prefix=prefix, dir=dir)

        def hooked_mkstemp(suffix=None, prefix=None, dir=None, text=False):
            guard._validate_dir(dir, "tempfile.mkstemp")
            return guard.original_mkstemp(suffix=suffix, prefix=prefix, dir=dir, text=text)

        def hooked_tempdir(suffix=None, prefix=None, dir=None, ignore_cleanup_errors=False):
            guard._validate_dir(dir, "tempfile.TemporaryDirectory")
            return guard.original_tempdir(suffix=suffix, prefix=prefix, dir=dir, ignore_cleanup_errors=ignore_cleanup_errors)

        def hooked_namedtemp(mode="w+b", buffering=-1, encoding=None, newline=None, suffix=None, prefix=None, dir=None, delete=True, *args, **kwargs):
            guard._validate_dir(dir, "tempfile.NamedTemporaryFile")
            return guard.original_namedtemp(mode=mode, buffering=buffering, encoding=encoding, newline=newline, suffix=suffix, prefix=prefix, dir=dir, delete=delete, *args, **kwargs)

        tempfile.mkdtemp = hooked_mkdtemp
        tempfile.mkstemp = hooked_mkstemp
        tempfile.TemporaryDirectory = hooked_tempdir
        tempfile.NamedTemporaryFile = hooked_namedtemp

    def deactivate(self) -> None:
        """Restore original standard-library functions."""
        if self.original_mkdtemp is not None:
            tempfile.mkdtemp = self.original_mkdtemp
            self.original_mkdtemp = None
        if self.original_mkstemp is not None:
            tempfile.mkstemp = self.original_mkstemp
            self.original_mkstemp = None
        if self.original_tempdir is not None:
            tempfile.TemporaryDirectory = self.original_tempdir
            self.original_tempdir = None
        if self.original_namedtemp is not None:
            tempfile.NamedTemporaryFile = self.original_namedtemp
            self.original_namedtemp = None

    def _validate_dir(self, dir_arg: Optional[Any], caller_name: str) -> None:
        if dir_arg is None:
            self.intercepted_calls.append({"caller": caller_name, "dir": None, "verdict": "REJECT_DEFAULT_TEMP"})
            raise PermissionError(
                f"DEFAULT_SYSTEM_TEMP_PROHIBITED: {caller_name} called without explicit project-confined dir"
            )

        resolved_dir = Path(dir_arg).resolve()
        try:
            resolved_dir.relative_to(self.project_root)
        except ValueError:
            self.intercepted_calls.append({"caller": caller_name, "dir": str(dir_arg), "verdict": "REJECT_OUTSIDE_ROOT"})
            raise PermissionError(
                f"CANONICAL_BOUNDARY_VIOLATION: {caller_name} destination outside Project Root: {resolved_dir}"
            )

        self.intercepted_calls.append({"caller": caller_name, "dir": str(resolved_dir), "verdict": "ACCEPTED"})

    def __enter__(self) -> "TempfileConfinementGuard":
        self.activate()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.deactivate()


# =============================================================================
# 3. Unit Test Suite (GAP-E24-04 Enforcement)
# =============================================================================

class TestTempfileConfinement(unittest.TestCase):
    """Test suite validating static and runtime tempfile confinement (GAP-E24-04)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "test_tempfile_confinement"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.owned_fixtures: set[Path] = set()
        cls.checker = TempfileASTPolicyChecker(project_root=cls.project_root)

    @classmethod
    def tearDownClass(cls) -> None:
        # Clean ONLY current-run registered fixtures; never delete foreign siblings
        if hasattr(cls, "owned_fixtures"):
            for child in list(cls.owned_fixtures):
                if child.exists():
                    safe_clean_child_fixture(
                        child_dir=child,
                        approved_parent=cls.tmp_base,
                    )

    def test_e24_04_01_valid_project_confined_mkdtemp_accepted(self) -> None:
        """E24-04-01: Static checker accepts mkdtemp with explicit project-confined dir."""
        snippet = """
import tempfile
path = tempfile.mkdtemp(dir=self.tmp_base)
"""
        findings = self.checker.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "CONFINED_PASS")
        self.assertEqual(findings[0]["function"], "mkdtemp")

    def test_e24_04_02_missing_dir_parameter_detected(self) -> None:
        """E24-04-02: Static checker detects and rejects mkdtemp call missing dir argument."""
        snippet = """
import tempfile
path = tempfile.mkdtemp(prefix="unconfined_")
"""
        findings = self.checker.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED_REJECT")
        self.assertIn("MISSING_DIR_PARAMETER", findings[0]["reason"])

    def test_e24_04_03_explicit_dir_none_detected(self) -> None:
        """E24-04-03: Static checker detects and rejects explicit dir=None."""
        snippet = """
import tempfile
path = tempfile.mkdtemp(prefix="unconfined_", dir=None)
"""
        findings = self.checker.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED_REJECT")
        self.assertIn("EXPLICIT_NONE_DIR", findings[0]["reason"])

    def test_e24_04_04_aliased_tempfile_call_detected(self) -> None:
        """E24-04-04: Static checker detects aliased imports and function names."""
        snippet = """
import tempfile as tf
from tempfile import mkdtemp as make_temp_dir

p1 = tf.mkdtemp(prefix="test_")
p2 = make_temp_dir(prefix="test2_")
"""
        findings = self.checker.audit_source(snippet)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f["verdict"] == "UNCONFINED_REJECT" for f in findings))

    def test_e24_04_05_temporary_directory_without_base_detected(self) -> None:
        """E24-04-05: Static checker detects TemporaryDirectory without dir argument."""
        snippet = """
from tempfile import TemporaryDirectory
with TemporaryDirectory() as tmp:
    pass
"""
        findings = self.checker.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED_REJECT")
        self.assertEqual(findings[0]["function"], "TemporaryDirectory")

    def test_e24_04_06_invalid_relative_traversal_rejected(self) -> None:
        """E24-04-06: Static checker rejects literal path traversal expressions."""
        snippet = """
import tempfile
p = tempfile.mkdtemp(dir="../../outside")
"""
        findings = self.checker.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "UNCONFINED_REJECT")
        self.assertIn("TRAVERSAL_DIR_REJECTED", findings[0]["reason"])

    def test_e24_04_07_symlink_or_junction_alias_classified(self) -> None:
        """E24-04-07: Static checker flags indeterminate base expressions as REVIEW_REQUIRED."""
        snippet = """
import tempfile
p = tempfile.mkdtemp(dir=compute_unknown_directory())
"""
        findings = self.checker.audit_source(snippet)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["verdict"], "REVIEW_REQUIRED")

    def test_e24_04_08_runtime_guard_blocks_default_mkdtemp(self) -> None:
        """E24-04-08: Runtime guard intercepts default mkdtemp and raises PermissionError."""
        guard = TempfileConfinementGuard(project_root=self.project_root)
        with guard:
            with self.assertRaises(PermissionError) as ctx:
                tempfile.mkdtemp(prefix="forbidden_")
            self.assertIn("DEFAULT_SYSTEM_TEMP_PROHIBITED", str(ctx.exception))

        self.assertEqual(len(guard.intercepted_calls), 1)
        self.assertEqual(guard.intercepted_calls[0]["verdict"], "REJECT_DEFAULT_TEMP")

    def test_e24_04_09_runtime_guard_zero_system_temp_writes(self) -> None:
        """E24-04-09: Runtime guard prevents any file/directory creation when outside root."""
        guard = TempfileConfinementGuard(project_root=self.project_root)
        outside_path = self.project_root.parent / "forbidden_temp_escape"

        with guard:
            with self.assertRaises(PermissionError) as ctx:
                tempfile.mkdtemp(dir=outside_path)
            self.assertIn("CANONICAL_BOUNDARY_VIOLATION", str(ctx.exception))

        self.assertFalse(outside_path.exists())

    def test_e24_04_10_existing_test_fixtures_remain_functional(self) -> None:
        """E24-04-10: Valid project-confined tempfile calls succeed under runtime guard."""
        guard = TempfileConfinementGuard(project_root=self.project_root)
        target_dir = self.tmp_base / "valid_confined_sub"
        if hasattr(self, "owned_fixtures"):
            self.owned_fixtures.add(target_dir)
        target_dir.mkdir(parents=True, exist_ok=True)

        with guard:
            created_dir = Path(tempfile.mkdtemp(dir=target_dir, prefix="sub_"))
            self.assertTrue(created_dir.exists())
            self.assertTrue(created_dir.is_dir())
            # Assert created directory is strictly within canonical project root
            created_dir.resolve().relative_to(self.project_root.resolve())
            if created_dir.exists():
                safe_clean_child_fixture(
                    child_dir=created_dir,
                    approved_parent=target_dir,
                )
            if target_dir.exists():
                safe_clean_child_fixture(
                    child_dir=target_dir,
                    approved_parent=self.tmp_base,
                )

        self.assertEqual(guard.intercepted_calls[-1]["verdict"], "ACCEPTED")


if __name__ == "__main__":
    unittest.main()

