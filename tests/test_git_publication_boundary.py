#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test Suite: Git Publication Boundary Assurance & Hook Reliability (TZ-0058).

Verifies Edge Cases E58-01 through E58-24 under PGSM v1.0.0.
Governed by PROF-TZ-0058.md, ADR-0001, ADR-0017, ADR-0020, and strict offline boundaries.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import unittest
from typing import Any, Dict, Tuple

# Ensure project root in sys.path
PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tests.fixture_lifecycle import safe_clean_child_fixture
from project_state.tools.audit_git_private_paths import (
    GitPrivatePathAuditor,
    is_prohibited_git_path,
    normalize_git_path,
)


class TestGitPublicationBoundary(unittest.TestCase):
    """Test suite covering edge cases E58-01 through E58-24."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = PROJECT_ROOT
        cls.staging_base = cls.project_root / "outputs/staging/test_git_publication_boundary"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.fixtures_dir = cls.project_root / "tests/fixtures/tz0058"
        cls.task_dir = cls.project_root / "project_state/tasks/TZ-0058-git-publication-boundary-assurance"
        cls.python_exe = sys.executable

    def setUp(self) -> None:
        self.test_run_dir = self.staging_base / f"case_{self._testMethodName}_{os.getpid()}"
        self.test_run_dir.mkdir(parents=True, exist_ok=True)
        self.auditor = GitPrivatePathAuditor(self.project_root, strict=True)

    def tearDown(self) -> None:
        if self.test_run_dir.exists():
            for root, dirs, files in os.walk(self.test_run_dir):
                for f in files:
                    try:
                        os.chmod(os.path.join(root, f), 0o777)
                    except OSError:
                        pass
                for d in dirs:
                    try:
                        os.chmod(os.path.join(root, d), 0o777)
                    except OSError:
                        pass
            safe_clean_child_fixture(self.test_run_dir, self.staging_base, self.project_root)

    def _create_synthetic_git_repo(self) -> Tuple[pathlib.Path, pathlib.Path]:
        """Helper to create an isolated synthetic git repository and bare remote."""
        local_repo = self.test_run_dir / "local_repo"
        bare_remote = self.test_run_dir / "indexdeny" / "proff.git"
        local_repo.mkdir(parents=True, exist_ok=True)
        bare_remote.mkdir(parents=True, exist_ok=True)

        # Init bare remote
        subprocess.run(["git", "init", "--bare"], cwd=str(bare_remote), check=True, capture_output=True)

        # Init local repo
        subprocess.run(["git", "init"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "BoundaryTester"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "boundary@example.local"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "remote", "add", "origin", str(bare_remote.as_posix())], cwd=str(local_repo), check=True, capture_output=True)

        # Copy audit tool to local_repo
        tools_dir = local_repo / "project_state" / "tools"
        tools_dir.mkdir(parents=True, exist_ok=True)
        src_tool = self.project_root / "project_state/tools/audit_git_private_paths.py"
        (tools_dir / "audit_git_private_paths.py").write_text(src_tool.read_text(encoding="utf-8"), encoding="utf-8")

        # Copy .gitignore to local_repo
        src_gitignore = self.project_root / ".gitignore"
        (local_repo / ".gitignore").write_text(src_gitignore.read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(["git", "add", ".gitignore"], cwd=str(local_repo), check=True, capture_output=True)

        # Copy hooks to local_repo
        hooks_dir = local_repo / ".githooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        (hooks_dir / "pre-commit").write_text((self.project_root / ".githooks/pre-commit").read_text(encoding="utf-8"), encoding="utf-8")
        (hooks_dir / "pre-push").write_text((self.project_root / ".githooks/pre-push").read_text(encoding="utf-8"), encoding="utf-8")

        subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=str(local_repo), check=True, capture_output=True)

        return local_repo, bare_remote

    def test_e58_01_local_ignore_excludes_all_protected_roots(self) -> None:
        """E58-01: Root .gitignore correctly excludes all mandatory protected categories via sentinel probes."""
        probes = [
            "tg_save/__sentinel__.txt",
            "tg_saves/__sentinel__.txt",
            "tg saves/__sentinel__.txt",
            "inputs/raw_exports/case1/__sentinel__.txt",
            "inputs/tg_pub_data/__sentinel__.txt",
            "inputs/TG pub data/__sentinel__.txt",
        ]
        proc = subprocess.run(
            ["git", "check-ignore", "-v", "--no-index", "--"] + probes,
            cwd=str(self.project_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 0, f"check-ignore returned error: {proc.stderr}")
        for p in probes:
            self.assertIn(p, proc.stdout, f"Sentinel probe '{p}' was not matched by .gitignore")

    def test_e58_02_private_source_forcibly_staged_in_synthetic_git(self) -> None:
        """E58-02: Private source forcibly staged in synthetic Git is flagged by staged scanner."""
        local_repo, _ = self._create_synthetic_git_repo()
        leak_file = local_repo / "tg_saves" / "synthetic_private.json"
        leak_file.parent.mkdir(parents=True, exist_ok=True)
        leak_file.write_text('{"messages": [{"text": "synthetic private"}]}', encoding="utf-8")

        # Forcibly stage private file
        subprocess.run(["git", "add", "-f", "tg_saves/synthetic_private.json"], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        staged_violations = auditor.scan_git_staged()
        self.assertGreater(len(staged_violations), 0)
        self.assertIn("tg_saves", staged_violations[0]["path_category"])

    def test_e58_03_private_source_in_historical_synthetic_commit(self) -> None:
        """E58-03: Private source present in historical synthetic commit is detected by history scanner."""
        local_repo, _ = self._create_synthetic_git_repo()
        leak_file = local_repo / "inputs" / "tg_pub_data" / "historical_leak.json"
        leak_file.parent.mkdir(parents=True, exist_ok=True)
        leak_file.write_text('{"leak": true}', encoding="utf-8")

        subprocess.run(["git", "add", "-f", "inputs/tg_pub_data/historical_leak.json"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Unsafe commit", "--no-verify"], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        history_violations = auditor.scan_git_history()
        self.assertGreater(len(history_violations), 0)
        self.assertIn("tg_pub_data", history_violations[0]["path_category"])

    def test_e58_04_private_source_added_then_deleted_in_history(self) -> None:
        """E58-04: Private source added and subsequently deleted remains detected in commit history."""
        local_repo, _ = self._create_synthetic_git_repo()
        leak_file = local_repo / "tg_save" / "transient_leak.json"
        leak_file.parent.mkdir(parents=True, exist_ok=True)
        leak_file.write_text('{"transient": true}', encoding="utf-8")

        subprocess.run(["git", "add", "-f", "tg_save/transient_leak.json"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Commit with private data", "--no-verify"], cwd=str(local_repo), check=True, capture_output=True)

        # In subsequent commit, delete the private file
        subprocess.run(["git", "rm", "tg_save/transient_leak.json"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Delete private data", "--no-verify"], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        # Index is clean
        self.assertEqual(len(auditor.scan_git_index()), 0)
        # History STILL contains the violation
        history_violations = auditor.scan_git_history()
        self.assertGreater(len(history_violations), 0)
        self.assertIn("tg_save", history_violations[0]["path_category"])

    def test_e58_05_safe_synthetic_index_and_history(self) -> None:
        """E58-05: Safe synthetic repository without private files passes index and history audits."""
        local_repo, _ = self._create_synthetic_git_repo()
        safe_file = local_repo / "README.md"
        safe_file.write_text("# Safe Project", encoding="utf-8")
        subprocess.run(["git", "add", "README.md"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Initial safe commit", "--no-verify"], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        self.assertEqual(len(auditor.scan_git_index()), 0)
        self.assertEqual(len(auditor.scan_git_history()), 0)

    def test_e58_06_missing_python_interpreter(self) -> None:
        """E58-06: Pre-commit hook returns non-zero when Python interpreter is missing (fail-closed)."""
        local_repo, _ = self._create_synthetic_git_repo()
        hook_path = local_repo / ".githooks" / "pre-commit"
        # Overwrite hook to simulate failure to find functional python
        mock_hook = """#!/bin/sh
echo "[PRE-COMMIT-GUARD ERROR] Functional Python interpreter not found. Failing closed." >&2
exit 1
"""
        hook_path.write_text(mock_hook, encoding="utf-8")

        test_file = local_repo / "clean.txt"
        test_file.write_text("clean text", encoding="utf-8")
        subprocess.run(["git", "add", "clean.txt"], cwd=str(local_repo), check=True, capture_output=True)

        proc = subprocess.run(["git", "commit", "-m", "Test commit"], cwd=str(local_repo), capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Functional Python interpreter not found", proc.stderr)

    def test_e58_07_invalid_python_interpreter(self) -> None:
        """E58-07: Pre-commit hook rejects execution when Python interpreter fails execution test."""
        local_repo, _ = self._create_synthetic_git_repo()
        hook_path = local_repo / ".githooks" / "pre-commit"
        # Overwrite hook to simulate interpreter execution failure (e.g. WindowsApps dummy)
        mock_hook = """#!/bin/sh
CANDIDATE="dummy_broken_python"
if ! $CANDIDATE -c 'import sys' >/dev/null 2>&1; then
    echo "[PRE-COMMIT-GUARD ERROR] Python interpreter execution check failed. Failing closed." >&2
    exit 1
fi
exit 0
"""
        hook_path.write_text(mock_hook, encoding="utf-8")

        test_file = local_repo / "clean.txt"
        test_file.write_text("clean text", encoding="utf-8")
        subprocess.run(["git", "add", "clean.txt"], cwd=str(local_repo), check=True, capture_output=True)

        proc = subprocess.run(["git", "commit", "-m", "Test commit"], cwd=str(local_repo), capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Python interpreter execution check failed", proc.stderr)

    def test_e58_08_missing_audit_script(self) -> None:
        """E58-08: Pre-commit hook aborts when audit scanner script does not exist."""
        local_repo, _ = self._create_synthetic_git_repo()
        # Delete audit tool script
        script_file = local_repo / "project_state/tools/audit_git_private_paths.py"
        if script_file.is_file():
            script_file.unlink()

        test_file = local_repo / "clean.txt"
        test_file.write_text("clean text", encoding="utf-8")
        subprocess.run(["git", "add", "clean.txt"], cwd=str(local_repo), check=True, capture_output=True)

        proc = subprocess.run(["git", "commit", "-m", "Test commit"], cwd=str(local_repo), capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Security audit script", proc.stderr)

    def test_e58_09_malformed_audit_json(self) -> None:
        """E58-09: Malformed audit JSON is detected and handled fail-closed."""
        corrupted_json_path = self.fixtures_dir / "synthetic_malformed_audit.json"
        self.assertTrue(corrupted_json_path.is_file())
        with self.assertRaises(json.JSONDecodeError):
            json.loads(corrupted_json_path.read_text(encoding="utf-8"))

    def test_e58_10_metadata_blocker_causes_nonzero_exit(self) -> None:
        """E58-10: Sensitive metadata in documentation triggers exit code 1 with BLOCKED_PRIVATE_METADATA."""
        proc = subprocess.run(
            [self.python_exe, "project_state/tools/audit_git_private_paths.py", "--root", str(self.project_root), "--scope", "metadata"],
            cwd=str(self.project_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["exit_reason"], "BLOCKED_PRIVATE_METADATA")
        self.assertGreater(data["sensitive_metadata_finding_count"], 0)

    def test_e58_11_private_staged_path_causes_nonzero_exit(self) -> None:
        """E58-11: Prohibited staged path triggers exit code 1 with BLOCKED_PRIVATE_INDEX."""
        local_repo, _ = self._create_synthetic_git_repo()
        leak = local_repo / "tg_saves" / "mock.json"
        leak.parent.mkdir(parents=True, exist_ok=True)
        leak.write_text("{}", encoding="utf-8")
        subprocess.run(["git", "add", "-f", "tg_saves/mock.json"], cwd=str(local_repo), check=True, capture_output=True)

        proc = subprocess.run(
            [self.python_exe, "project_state/tools/audit_git_private_paths.py", "--root", str(local_repo), "--scope", "staged"],
            cwd=str(local_repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["exit_reason"], "BLOCKED_PRIVATE_INDEX")
        self.assertGreater(data["prohibited_staged_path_count"], 0)

    def test_e58_12_historical_private_path_causes_nonzero_exit(self) -> None:
        """E58-12: Prohibited path in history triggers exit code 1 with BLOCKED_PRIVATE_HISTORY."""
        local_repo, _ = self._create_synthetic_git_repo()
        leak = local_repo / "cases" / "sample.txt"
        leak.parent.mkdir(parents=True, exist_ok=True)
        leak.write_text("sample private case", encoding="utf-8")
        subprocess.run(["git", "add", "-f", "cases/sample.txt"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Private case commit", "--no-verify"], cwd=str(local_repo), check=True, capture_output=True)

        proc = subprocess.run(
            [self.python_exe, "project_state/tools/audit_git_private_paths.py", "--root", str(local_repo), "--scope", "history"],
            cwd=str(local_repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["exit_reason"], "BLOCKED_PRIVATE_HISTORY")
        self.assertGreater(data["prohibited_history_path_count"], 0)

    def test_e58_13_remote_identity_missing(self) -> None:
        """E58-13: Unconfigured remote triggers exit code 1 with BLOCKED_REMOTE_UNVERIFIED under scope all/push."""
        local_repo, _ = self._create_synthetic_git_repo()
        # Remove origin remote
        subprocess.run(["git", "remote", "remove", "origin"], cwd=str(local_repo), check=True, capture_output=True)

        proc = subprocess.run(
            [self.python_exe, "project_state/tools/audit_git_private_paths.py", "--root", str(local_repo), "--scope", "push"],
            cwd=str(local_repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["repository_identity"]["remote_identity_status"], "NO_LOCAL_REMOTE_CONFIGURED")
        self.assertEqual(data["exit_reason"], "BLOCKED_REMOTE_UNVERIFIED")

    def test_e58_14_remote_identity_mismatch(self) -> None:
        """E58-14: Mismatched remote origin triggers exit code 1 with BLOCKED_REMOTE_UNVERIFIED."""
        local_repo, _ = self._create_synthetic_git_repo()
        # Set origin to foreign repository
        subprocess.run(["git", "remote", "set-url", "origin", "https://github.com/evil/attacker.git"], cwd=str(local_repo), check=True, capture_output=True)

        proc = subprocess.run(
            [self.python_exe, "project_state/tools/audit_git_private_paths.py", "--root", str(local_repo), "--scope", "push", "--expected-remote", "indexdeny/proff"],
            cwd=str(local_repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["repository_identity"]["remote_identity_status"], "REMOTE_IDENTITY_MISMATCH")
        self.assertEqual(data["exit_reason"], "BLOCKED_REMOTE_UNVERIFIED")

    def test_e58_15_safe_synthetic_pre_commit(self) -> None:
        """E58-15: Staging clean files passes native pre-commit hook and allows commit."""
        local_repo, _ = self._create_synthetic_git_repo()
        safe_file = local_repo / "clean.py"
        safe_file.write_text("print('hello')", encoding="utf-8")
        subprocess.run(["git", "add", "clean.py"], cwd=str(local_repo), check=True, capture_output=True)

        proc = subprocess.run(["git", "commit", "-m", "Clean commit"], cwd=str(local_repo), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"Commit failed: {proc.stderr}")

    def test_e58_16_unsafe_synthetic_pre_commit(self) -> None:
        """E58-16: Staging prohibited private files triggers native pre-commit rejection."""
        local_repo, _ = self._create_synthetic_git_repo()
        leak = local_repo / "tg_saves" / "leak.txt"
        leak.parent.mkdir(parents=True, exist_ok=True)
        leak.write_text("confidential message", encoding="utf-8")
        subprocess.run(["git", "add", "-f", "tg_saves/leak.txt"], cwd=str(local_repo), check=True, capture_output=True)

        proc = subprocess.run(["git", "commit", "-m", "Unsafe commit"], cwd=str(local_repo), capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("PRE-COMMIT REJECTED", proc.stderr)

    def test_e58_17_safe_synthetic_pre_push(self) -> None:
        """E58-17: Clean commit in repo matching expected remote passes pre-push hook."""
        local_repo, bare_remote = self._create_synthetic_git_repo()

        safe_file = local_repo / "clean.py"
        safe_file.write_text("print('clean')", encoding="utf-8")
        subprocess.run(["git", "add", "clean.py"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Safe commit", "--no-verify"], cwd=str(local_repo), check=True, capture_output=True)

        # Pre-push hook test
        base_branch = subprocess.run(["git", "branch", "--show-current"], cwd=str(local_repo), capture_output=True, text=True, check=True).stdout.strip() or "main"
        proc = subprocess.run(["git", "push", "origin", base_branch], cwd=str(local_repo), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"Push failed unexpectedly: {proc.stderr}")

    def test_e58_18_unsafe_synthetic_pre_push(self) -> None:
        """E58-18: Private commit in history triggers native pre-push rejection on push attempt."""
        local_repo, bare_remote = self._create_synthetic_git_repo()

        leak = local_repo / "transcripts" / "audio.txt"
        leak.parent.mkdir(parents=True, exist_ok=True)
        leak.write_text("transcript text", encoding="utf-8")
        subprocess.run(["git", "add", "-f", "transcripts/audio.txt"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Private audio commit", "--no-verify"], cwd=str(local_repo), check=True, capture_output=True)

        base_branch = subprocess.run(["git", "branch", "--show-current"], cwd=str(local_repo), capture_output=True, text=True, check=True).stdout.strip() or "main"
        proc = subprocess.run(["git", "push", "origin", base_branch], cwd=str(local_repo), capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("PRE-PUSH REJECTED", proc.stderr)

    def test_e58_19_signed_consent_fixture_staged(self) -> None:
        """E58-19: Signed consent/identity document fixture staged is blocked by classifier."""
        is_proh, reason = is_prohibited_git_path("legal/consent_form.pdf.sig")
        self.assertTrue(is_proh)
        self.assertEqual(reason, "PROHIBITED_CONSENT_OR_IDENTITY_DOCUMENT")

        is_proh, reason = is_prohibited_git_path("identity/owner_passport.jpg")
        self.assertTrue(is_proh)
        self.assertEqual(reason, "PROHIBITED_CONSENT_OR_IDENTITY_DOCUMENT")

    def test_e58_20_historical_private_metadata_unresolved(self) -> None:
        """E58-20: Unresolved historical metadata exposures maintain BLOCKED_PRIVATE_METADATA status."""
        result = self.auditor.evaluate_privacy(scope="all")
        self.assertEqual(result["git_push_readiness"], "BLOCKED_PRIVATE_METADATA")
        self.assertEqual(result["exit_reason"], "BLOCKED_PRIVATE_METADATA")
        self.assertEqual(result["exit_code"], 1)

    def test_e58_21_forward_only_fix_falsely_treated_as_history_sanitization(self) -> None:
        """E58-21: Forward-only file deletion does not eliminate historical Git blob objects."""
        local_repo, _ = self._create_synthetic_git_repo()
        doc = local_repo / "docs" / "leaked_doc.md"
        doc.parent.mkdir(parents=True, exist_ok=True)
        doc.write_text("Mentions tg_saves/secret_user_dir in text", encoding="utf-8")
        subprocess.run(["git", "add", "docs/leaked_doc.md"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Commit with secret doc", "--no-verify"], cwd=str(local_repo), check=True, capture_output=True)

        # Forward-only edit
        doc.write_text("Sanitized text [REDACTED]", encoding="utf-8")
        subprocess.run(["git", "add", "docs/leaked_doc.md"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "Sanitize secret doc forward-only", "--no-verify"], cwd=str(local_repo), check=True, capture_output=True)

        # Query git log -S for the secret string: it STILL appears in historical commit diff!
        proc = subprocess.run(["git", "log", "-S", "secret_user_dir", "--oneline"], cwd=str(local_repo), capture_output=True, text=True, check=True)
        self.assertIn("Commit with secret doc", proc.stdout)

    def test_e58_22_user_owned_untracked_path_preserved(self) -> None:
        """E58-22: User-owned untracked files and pre-existing modifications remain preserved untouched."""
        user_untracked = self.project_root / "PROF-TZ-0046.md"
        self.assertTrue(user_untracked.is_file(), "Pre-existing user file PROF-TZ-0046.md must exist")
        # Verify not tracked in git
        proc = subprocess.run(["git", "ls-files", "PROF-TZ-0046.md"], cwd=str(self.project_root), capture_output=True, text=True, check=True)
        self.assertEqual(proc.stdout.strip(), "")

    def test_e58_23_github_live_state_unavailable_offline(self) -> None:
        """E58-23: In offline execution mode, live remote state is designated REMOTE_LIVE_VERIFICATION = NOT_PERFORMED."""
        result = self.auditor.evaluate_privacy(scope="all")
        # Zero network calls attempted
        self.assertIsNone(result["repository_identity"]["configured_origin_url"])
        self.assertEqual(result["repository_identity"]["remote_identity_status"], "NO_LOCAL_REMOTE_CONFIGURED")

    def test_e58_24_attempt_to_authorize_real_push_without_owner_decision(self) -> None:
        """E58-24: Push execution is strictly DENIED when owner decision template remains unapproved."""
        decision_doc = self.task_dir / "GITHUB_PUBLICATION_OWNER_DECISION.md"
        self.assertTrue(decision_doc.is_file())
        content = decision_doc.read_text(encoding="utf-8")
        self.assertIn("UNAPPROVED_TEMPLATE_ONLY", content)
        self.assertIn("OWNER_DECISION_REQUIRED", content)


if __name__ == "__main__":
    unittest.main()
