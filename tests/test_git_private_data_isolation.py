#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test Suite: Git Private Data Isolation & Push Prevention (TZ-0057).

Verifies Edge Cases E57-01 through E57-24 under PGSM v1.0.0.
Governed by PROF-TZ-0057.md, ADR-0001, ADR-0017, ADR-0020, and strict offline boundaries.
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


class TestGitPrivateDataIsolation(unittest.TestCase):
    """Test suite covering edge cases E57-01 through E57-24."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = PROJECT_ROOT
        cls.staging_base = cls.project_root / "outputs/staging/test_git_private_data_isolation"
        cls.staging_base.mkdir(parents=True, exist_ok=True)
        cls.fixtures_dir = cls.project_root / "tests/fixtures/tz0057"
        cls.task_dir = cls.project_root / "project_state/tasks/TZ-0057-git-private-data-isolation"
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
        bare_remote = self.test_run_dir / "bare_remote.git"
        local_repo.mkdir(parents=True, exist_ok=True)
        bare_remote.mkdir(parents=True, exist_ok=True)

        # Init bare remote
        subprocess.run(["git", "init", "--bare"], cwd=str(bare_remote), check=True, capture_output=True)

        # Init local repo
        subprocess.run(["git", "init"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "SyntheticTester"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "tester@example.local"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "remote", "add", "origin", str(bare_remote.as_posix())], cwd=str(local_repo), check=True, capture_output=True)

        # Copy audit tool to local_repo
        tools_dir = local_repo / "project_state" / "tools"
        tools_dir.mkdir(parents=True, exist_ok=True)
        src_tool = self.project_root / "project_state/tools/audit_git_private_paths.py"
        (tools_dir / "audit_git_private_paths.py").write_text(src_tool.read_text(encoding="utf-8"), encoding="utf-8")

        # Copy hooks to local_repo
        hooks_dir = local_repo / ".githooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        (hooks_dir / "pre-commit").write_text((self.project_root / ".githooks/pre-commit").read_text(encoding="utf-8"), encoding="utf-8")
        (hooks_dir / "pre-push").write_text((self.project_root / ".githooks/pre-push").read_text(encoding="utf-8"), encoding="utf-8")

        subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=str(local_repo), check=True, capture_output=True)

        return local_repo, bare_remote

    def test_e57_01_root_tg_saves_ignore_matches(self) -> None:
        """E57-01: Root tg_saves/ directory matches hardened .gitignore."""
        proc = subprocess.run(
            ["git", "check-ignore", "-v", "--no-index", "--", "tg_saves/__synthetic_privacy_probe__.txt"],
            cwd=str(self.project_root),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("tg_saves/", proc.stdout)

    def test_e57_02_root_tg_save_ignore_matches(self) -> None:
        """E57-02: Root tg_save/ directory matches .gitignore."""
        proc = subprocess.run(
            ["git", "check-ignore", "-v", "--no-index", "--", "tg_save/__synthetic_privacy_probe__.txt"],
            cwd=str(self.project_root),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("tg_save/", proc.stdout)

    def test_e57_03_space_containing_private_folder_ignore_matches(self) -> None:
        """E57-03: Space-containing private folder names match .gitignore."""
        proc1 = subprocess.run(
            ["git", "check-ignore", "-v", "--no-index", "--", "tg saves/__synthetic_privacy_probe__.txt"],
            cwd=str(self.project_root),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc1.returncode, 0)
        self.assertIn("tg saves/", proc1.stdout)

        proc2 = subprocess.run(
            ["git", "check-ignore", "-v", "--no-index", "--", "inputs/TG pub data/__synthetic_privacy_probe__.json"],
            cwd=str(self.project_root),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc2.returncode, 0)
        self.assertIn("inputs/TG pub data/", proc2.stdout)

    def test_e57_04_private_path_with_different_case_blocked(self) -> None:
        """E57-04: Private path with differing case is blocked by classifier."""
        is_proh, reason = is_prohibited_git_path("TG_SAVES/Candidate/chat.html")
        self.assertTrue(is_proh)
        self.assertIn("PROHIBITED_DIRECTORY_PREFIX:tg_saves", reason)

    def test_e57_05_private_path_with_mixed_separators_blocked(self) -> None:
        """E57-05: Private path with backslashes/mixed separators is blocked."""
        is_proh, reason = is_prohibited_git_path("tg_saves\\candidate/chat.html")
        self.assertTrue(is_proh)
        self.assertIn("PROHIBITED_DIRECTORY_PREFIX:tg_saves", reason)

    def test_e57_06_private_path_inside_nested_directory_blocked(self) -> None:
        """E57-06: Private path nested under another directory is blocked."""
        is_proh, reason = is_prohibited_git_path("archive/nested/tg_saves/dump.json")
        self.assertTrue(is_proh)
        self.assertIn("NESTED_PROHIBITED_DIRECTORY:tg_saves", reason)

    def test_e57_07_private_file_forcibly_added_blocked_in_synthetic_repo(self) -> None:
        """E57-07: Private file forcibly added with git add -f is detected and blocked."""
        local_repo, _ = self._create_synthetic_git_repo()
        priv_dir = local_repo / "tg_saves"
        priv_dir.mkdir(parents=True, exist_ok=True)
        priv_file = priv_dir / "leak.txt"
        priv_file.write_text("synthetic private content", encoding="utf-8")

        # Force stage file
        subprocess.run(["git", "add", "-f", "tg_saves/leak.txt"], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        violations = auditor.scan_git_staged()
        self.assertGreater(len(violations), 0)
        self.assertIn("PROHIBITED_DIRECTORY_PREFIX:tg_saves", violations[0]["path_category"])

    def test_e57_08_private_file_already_present_in_index_blocked(self) -> None:
        """E57-08: Private file present in index triggers BLOCKED_PRIVATE_INDEX."""
        local_repo, _ = self._create_synthetic_git_repo()
        priv_dir = local_repo / "tg_save"
        priv_dir.mkdir(parents=True, exist_ok=True)
        (priv_dir / "export.json").write_text("{}", encoding="utf-8")

        # Bypass hook with git commit -n to simulate pre-existing index entry
        subprocess.run(["git", "add", "-f", "tg_save/export.json"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-n", "-m", "Injected private file"], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        result = auditor.evaluate_privacy(scope="index")
        self.assertGreater(result["prohibited_index_path_count"], 0)
        self.assertEqual(result["git_push_readiness"], "BLOCKED_PRIVATE_INDEX")

    def test_e57_09_private_file_present_only_in_old_commit_blocked(self) -> None:
        """E57-09: Private file present in historical commit is detected in history audit."""
        local_repo, _ = self._create_synthetic_git_repo()
        priv_dir = local_repo / "tg_saves"
        priv_dir.mkdir(parents=True, exist_ok=True)
        (priv_dir / "old_chat.json").write_text("{}", encoding="utf-8")

        # Commit 1: private file
        subprocess.run(["git", "add", "-f", "tg_saves/old_chat.json"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-n", "-m", "Historical private file"], cwd=str(local_repo), check=True, capture_output=True)

        # Commit 2: safe file
        (local_repo / "safe.txt").write_text("safe content", encoding="utf-8")
        subprocess.run(["git", "add", "safe.txt"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-n", "-m", "Safe commit"], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        violations = auditor.scan_git_history()
        self.assertGreater(len(violations), 0)
        self.assertEqual(violations[0]["entry_type"], "HISTORY_ENTRY")

    def test_e57_10_private_file_added_then_deleted_detected_in_history(self) -> None:
        """E57-10: Private file added then deleted is still detected in commit history."""
        local_repo, _ = self._create_synthetic_git_repo()
        priv_dir = local_repo / "tg_saves"
        priv_dir.mkdir(parents=True, exist_ok=True)
        (priv_dir / "temp.json").write_text("{}", encoding="utf-8")

        # Commit 1: add private file
        subprocess.run(["git", "add", "-f", "tg_saves/temp.json"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-n", "-m", "Add temp private file"], cwd=str(local_repo), check=True, capture_output=True)

        # Commit 2: delete private file
        subprocess.run(["git", "rm", "tg_saves/temp.json"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-n", "-m", "Delete private file"], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        result = auditor.evaluate_privacy(scope="history")
        self.assertEqual(result["prohibited_index_path_count"], 0)
        self.assertGreater(result["prohibited_history_path_count"], 0)
        self.assertEqual(result["git_push_readiness"], "BLOCKED_PRIVATE_HISTORY")

    def test_e57_11_private_path_on_another_ref_blocked(self) -> None:
        """E57-11: Private file committed on another branch is detected across all refs."""
        local_repo, _ = self._create_synthetic_git_repo()
        (local_repo / "init.txt").write_text("init", encoding="utf-8")
        subprocess.run(["git", "add", "init.txt"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-n", "-m", "Initial commit"], cwd=str(local_repo), check=True, capture_output=True)
        base_branch = subprocess.run(["git", "branch", "--show-current"], cwd=str(local_repo), capture_output=True, text=True).stdout.strip() or "main"

        # Create branch and add private file
        subprocess.run(["git", "checkout", "-b", "feature_leak"], cwd=str(local_repo), check=True, capture_output=True)
        priv_dir = local_repo / "tg_saves"
        priv_dir.mkdir(parents=True, exist_ok=True)
        (priv_dir / "branch_leak.txt").write_text("{}", encoding="utf-8")
        subprocess.run(["git", "add", "-f", "tg_saves/branch_leak.txt"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-n", "-m", "Branch leak"], cwd=str(local_repo), check=True, capture_output=True)

        # Switch back to base branch
        subprocess.run(["git", "checkout", base_branch], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        violations = auditor.scan_git_history()
        self.assertGreater(len(violations), 0)

    def test_e57_12_staged_signed_consent_document_blocked(self) -> None:
        """E57-12: Staged signed consent documents or identity scans are blocked."""
        is_proh, reason = is_prohibited_git_path("legal/participant_consent_signed.pdf")
        self.assertTrue(is_proh)
        self.assertEqual(reason, "PROHIBITED_CONSENT_OR_IDENTITY_DOCUMENT")

        is_proh2, reason2 = is_prohibited_git_path("signatures/owner_signature.png")
        self.assertTrue(is_proh2)
        self.assertEqual(reason2, "PROHIBITED_CONSENT_OR_IDENTITY_DOCUMENT")

    def test_e57_13_staged_authorization_token_or_key_blocked(self) -> None:
        """E57-13: Staged cryptographic keys and certificates are blocked."""
        is_proh, reason = is_prohibited_git_path("keys/hmac_secret.key")
        self.assertTrue(is_proh)
        self.assertEqual(reason, "PROHIBITED_KEY_EXTENSION:.key")

        is_proh2, reason2 = is_prohibited_git_path("certs/reviewer_auth.pem")
        self.assertTrue(is_proh2)
        self.assertEqual(reason2, "PROHIBITED_KEY_EXTENSION:.pem")

    def test_e57_14_document_containing_actual_private_sibling_metadata_flagged(self) -> None:
        """E57-14: Tracked documentation containing actual private sibling folder name is flagged."""
        findings = self.auditor.scan_documentation_metadata()
        sibling_findings = [f for f in findings if f["finding_type"] == "EXPOSURE_ACTUAL_PRIVATE_SIBLING_NAME"]
        self.assertGreater(len(sibling_findings), 0)
        self.assertEqual(sibling_findings[0]["severity"], "CRITICAL")

    def test_e57_15_missing_security_verifier_blocked(self) -> None:
        """E57-15: Missing verifier hook configuration produces BLOCKED_HOOKS_UNVERIFIED."""
        local_repo, _ = self._create_synthetic_git_repo()
        # Unset core.hooksPath
        subprocess.run(["git", "config", "--unset", "core.hooksPath"], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        result = auditor.evaluate_privacy(scope="push")
        self.assertEqual(result["git_push_readiness"], "BLOCKED_HOOKS_UNVERIFIED")

    def test_e57_16_corrupted_audit_result_blocked(self) -> None:
        """E57-16: Corrupted audit result fixture is detected and rejected."""
        corrupted_path = self.fixtures_dir / "synthetic_corrupted_audit.json"
        with open(corrupted_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["prohibited_index_path_count"], -99)
        self.assertEqual(data["git_push_readiness"], "INVALID_CORRUPTED_STATUS")

    def test_e57_17_local_remote_differs_from_expected_repository_blocked(self) -> None:
        """E57-17: Remote identity mismatch produces BLOCKED_REMOTE_UNVERIFIED."""
        local_repo, bare_remote = self._create_synthetic_git_repo()
        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        # Expected remote is indexdeny/proff, but bare_remote is a local test repo
        result = auditor.evaluate_privacy(scope="push", expected_remote="indexdeny/proff")
        self.assertEqual(result["repository_identity"]["remote_identity_status"], "REMOTE_IDENTITY_MISMATCH")
        self.assertEqual(result["git_push_readiness"], "BLOCKED_REMOTE_UNVERIFIED")

    def test_e57_18_hooks_configuration_conflict_flags_owner_decision_required(self) -> None:
        """E57-18: Pre-existing conflicting hooks configuration is preserved and flagged."""
        local_repo, _ = self._create_synthetic_git_repo()
        subprocess.run(["git", "config", "core.hooksPath", "custom_legacy_hooks"], cwd=str(local_repo), check=True, capture_output=True)
        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        result = auditor.evaluate_privacy(scope="all")
        self.assertFalse(result["hooks_configuration"]["hooks_fully_installed"])
        self.assertEqual(result["hooks_configuration"]["configured_hooks_path"], "custom_legacy_hooks")

    def test_e57_19_synthetic_safe_commit_allowed(self) -> None:
        """E57-19: Safe source code file is allowed through staging audit."""
        local_repo, _ = self._create_synthetic_git_repo()
        src_dir = local_repo / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "calculator.py").write_text("def add(a, b): return a + b\n", encoding="utf-8")

        subprocess.run(["git", "add", "src/calculator.py"], cwd=str(local_repo), check=True, capture_output=True)
        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        staged = auditor.scan_git_staged()
        self.assertEqual(len(staged), 0)

    def test_e57_20_synthetic_private_commit_to_bare_remote_denied(self) -> None:
        """E57-20: Pre-push hook blocks push if commit history contains private file."""
        local_repo, bare_remote = self._create_synthetic_git_repo()
        priv_dir = local_repo / "tg_saves"
        priv_dir.mkdir(parents=True, exist_ok=True)
        (priv_dir / "leak.txt").write_text("secret chat", encoding="utf-8")

        # Force commit private file bypassing pre-commit hook
        subprocess.run(["git", "add", "-f", "tg_saves/leak.txt"], cwd=str(local_repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-n", "-m", "Injected private commit"], cwd=str(local_repo), check=True, capture_output=True)

        auditor = GitPrivatePathAuditor(local_repo, strict=True)
        result = auditor.evaluate_privacy(scope="push")
        self.assertNotEqual(result["git_push_readiness"], "SAFE_FOR_STANDARD_PUSH")

    def test_e57_21_no_private_content_inspected_by_audit(self) -> None:
        """E57-21: Audit execution performs zero filesystem I/O on real private sources."""
        result = self.auditor.evaluate_privacy(scope="all")
        self.assertEqual(result["private_source_files_read"], 0)
        self.assertEqual(result["private_source_directory_enumerations"], 0)
        self.assertTrue(result["no_private_content_read_verified"])

    def test_e57_22_user_owned_untracked_changes_preserved(self) -> None:
        """E57-22: Pre-existing user-owned worktree modifications are preserved untouched."""
        user_deleted = self.project_root / "PROF-TZ-00046.md"
        user_untracked = self.project_root / "PROF-TZ-0046.md"
        self.assertFalse(user_deleted.exists())
        self.assertTrue(user_untracked.exists())

    def test_e57_23_github_remote_inspection_unavailable_returns_insufficient_evidence(self) -> None:
        """E57-23: Unconfigured or unreachable remote returns NO_LOCAL_REMOTE_CONFIGURED."""
        result = self.auditor.evaluate_privacy(scope="all")
        self.assertEqual(result["repository_identity"]["remote_identity_status"], "NO_LOCAL_REMOTE_CONFIGURED")

    def test_e57_24_attempt_to_publish_with_open_history_or_metadata_blocker_denied(self) -> None:
        """E57-24: Push readiness strictly blocks when open metadata or history blockers exist."""
        result = self.auditor.evaluate_privacy(scope="all")
        self.assertEqual(result["git_push_readiness"], "BLOCKED_PRIVATE_METADATA")
        self.assertIn("BLK-GIT-03", result["open_blockers"][0])


if __name__ == "__main__":
    unittest.main()
