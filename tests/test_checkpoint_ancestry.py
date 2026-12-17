# -*- coding: utf-8 -*-
"""Git Checkpoint Ancestry Verification Test Suite (TZ-0024 / E21-01 Forward-Only Closure).

Implements verifiable, forward-only Git checkpoint ancestry verification for
predecessor checkpoint ea836a4c... (Task TZ-0020) without arbitrary history
depth limits, resolving GAP-E21-01.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


def _safe_rmtree(path: Path) -> None:
    """Recursively remove a directory on Windows handling read-only git objects."""
    def _onerror(func, p, excinfo):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except Exception:
            pass

    if path.exists():
        shutil.rmtree(path, onerror=_onerror)


class TestCheckpointAncestry(unittest.TestCase):
    """Test suite for Git commit object validity and ancestry verification."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.tz0020_sha = "ea836a4c6a307381fe55169ab219ca04e63f1fd5"
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "ancestry_tests"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        _safe_rmtree(cls.tmp_base)

    def _run_git(self, args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        target_cwd = str(cwd or self.project_root)
        return subprocess.run(
            ["git"] + args,
            cwd=target_cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_e24_tz0020_checkpoint_ancestry_verified(self) -> None:
        """E24-01 / GAP-E21-01: Confirm TZ-0020 commit ea836a4c... Is a valid Git object and ancestor of HEAD."""
        # 1. Verify commit object exists and is valid
        cat_proc = self._run_git(["cat-file", "-e", self.tz0020_sha])
        self.assertEqual(
            cat_proc.returncode,
            0,
            f"Commit {self.tz0020_sha} does not exist in local Git object database: {cat_proc.stderr}",
        )

        # 2. Verify commit type is 'commit'
        type_proc = self._run_git(["cat-file", "-t", self.tz0020_sha])
        self.assertEqual(type_proc.returncode, 0)
        self.assertEqual(type_proc.stdout.strip(), "commit")

        # 3. Verify ancestry without fixed history-depth limit using git merge-base --is-ancestor
        ancestor_proc = self._run_git(["merge-base", "--is-ancestor", self.tz0020_sha, "HEAD"])
        self.assertEqual(
            ancestor_proc.returncode,
            0,
            f"Commit {self.tz0020_sha} is not an ancestor of current HEAD: {ancestor_proc.stderr}",
        )

    def test_e24_nonexistent_commit_rejected(self) -> None:
        """Negative test: A non-existent commit SHA fails object verification and ancestry check."""
        bogus_sha = "f" * 40
        cat_proc = self._run_git(["cat-file", "-e", bogus_sha])
        self.assertNotEqual(cat_proc.returncode, 0)

        ancestor_proc = self._run_git(["merge-base", "--is-ancestor", bogus_sha, "HEAD"])
        self.assertNotEqual(ancestor_proc.returncode, 0)

    def test_e24_non_ancestor_commit_rejected_in_isolated_synthetic_repo(self) -> None:
        """Negative test: An existing commit on an orphaned or divergent branch fails --is-ancestor."""
        synthetic_repo = Path(tempfile.mkdtemp(dir=self.tmp_base, prefix="repo_divergent_"))
        try:
            self._run_git(["init", "-b", "main"], cwd=synthetic_repo)
            self._run_git(["config", "user.name", "Test Runner"], cwd=synthetic_repo)
            self._run_git(["config", "user.email", "test@example.com"], cwd=synthetic_repo)

            # Initial commit on main branch
            file_a = synthetic_repo / "file_a.txt"
            file_a.write_text("commit a", encoding="utf-8")
            self._run_git(["add", "file_a.txt"], cwd=synthetic_repo)
            self._run_git(["commit", "-m", "initial commit on branch main"], cwd=synthetic_repo)
            main_head = self._run_git(["rev-parse", "HEAD"], cwd=synthetic_repo).stdout.strip()

            # Create an orphan/divergent branch with its own separate root commit
            self._run_git(["checkout", "--orphan", "divergent_branch"], cwd=synthetic_repo)
            file_b = synthetic_repo / "file_b.txt"
            file_b.write_text("commit b", encoding="utf-8")
            self._run_git(["add", "file_b.txt"], cwd=synthetic_repo)
            self._run_git(["commit", "-m", "divergent root commit"], cwd=synthetic_repo)
            divergent_sha = self._run_git(["rev-parse", "HEAD"], cwd=synthetic_repo).stdout.strip()

            # Switch back to main
            checkout_res = self._run_git(["checkout", "main"], cwd=synthetic_repo)
            self.assertEqual(checkout_res.returncode, 0)

            # Verify divergent_sha exists in repo
            self.assertEqual(self._run_git(["cat-file", "-e", divergent_sha], cwd=synthetic_repo).returncode, 0)
            self.assertNotEqual(divergent_sha, main_head)

            # Assert divergent_sha is NOT an ancestor of main_head
            anc_res = self._run_git(["merge-base", "--is-ancestor", divergent_sha, main_head], cwd=synthetic_repo)
            self.assertNotEqual(anc_res.returncode, 0, "Divergent root commit must not be reported as ancestor")
        finally:
            _safe_rmtree(synthetic_repo)

    def test_e24_malformed_sha_rejected(self) -> None:
        """Negative test: Non-hex or invalid-length commit identifier fails validation."""
        for malformed in ["not_a_sha", "12345", "g" * 40, "../path/traversal"]:
            cat_proc = self._run_git(["cat-file", "-e", malformed])
            self.assertNotEqual(cat_proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
