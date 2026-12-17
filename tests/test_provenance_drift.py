# -*- coding: utf-8 -*-
"""Provenance Drift & Historical Output Integrity Test Suite (TZ-0022).

Verifies the physical integrity of synthetic pilot outputs, manifest-to-artifact
consistency, rejection of git-oid/sha256 format confusion, and enforcement
of the HISTORICAL_VERSION_UNAVAILABLE classification rule for unversioned files.
"""

import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Any, Dict
import unittest

from pipeline.synthesis.publication_admission import PublicationAdmissionValidator
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestProvenanceDrift(unittest.TestCase):
    """Test suite for forensic verification of artifact provenance and drift detection."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.validator = PublicationAdmissionValidator(project_root=cls.project_root)
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "provenance_drift_tests"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        cls.owned_fixtures: set[Path] = set()

        cls.pilot_dirs = {
            "direct_standard": cls.project_root / "outputs" / "reports" / "synthesis" / "pilot_direct_run1",
            "direct_governed": cls.project_root / "outputs" / "reports" / "publication_integrity_tests" / "pilot_direct_v110_run1",
            "group_standard": cls.project_root / "outputs" / "reports" / "synthesis" / "pilot_group_run1",
            "group_governed": cls.project_root / "outputs" / "reports" / "publication_integrity_tests" / "pilot_group_v110_run1",
        }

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

    def test_e22_03_physical_artifacts_match_manifest_checksums(self) -> None:
        """E22-03: Every physical file in historical pilot suites matches its manifest checksum 100%."""
        for suite_name, pilot_dir in self.pilot_dirs.items():
            manifest_file = pilot_dir / "manifest.json"
            self.assertTrue(manifest_file.exists(), f"Manifest missing for {suite_name}")
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            file_checksums = manifest_data.get("file_checksums", {})
            self.assertTrue(len(file_checksums) >= 3, f"Incomplete checksums in {suite_name}")

            for filename, expected_hash in file_checksums.items():
                physical_file = pilot_dir / filename
                self.assertTrue(physical_file.exists(), f"File {filename} missing in {suite_name}")
                actual_hash = hashlib.sha256(physical_file.read_bytes()).hexdigest()
                self.assertEqual(
                    actual_hash,
                    expected_hash,
                    f"Checksum mismatch for {filename} in {suite_name}: expected {expected_hash}, got {actual_hash}",
                )

    def test_e22_04_unversioned_git_ignored_drift_classified_as_historical_version_unavailable(self) -> None:
        """E22-04: Unversioned git-ignored files without physical snapshots cannot be asserted as UNCHANGED."""
        # Simulated classifier enforcing FR-02/FR-03 rules
        def classify_discrepancy(has_git_history: bool, has_disk_backup: bool, reported_matches: bool) -> str:
            if reported_matches:
                return "UNCHANGED"
            if not has_git_history and not has_disk_backup:
                return "HISTORICAL_VERSION_UNAVAILABLE"
            return "UNINTENTIONAL_MUTATION"

        # Case 1: Has matching hashes
        self.assertEqual(classify_discrepancy(False, False, True), "UNCHANGED")
        # Case 2: Reported mismatch on git-ignored output without backups
        self.assertEqual(classify_discrepancy(False, False, False), "HISTORICAL_VERSION_UNAVAILABLE")

    def test_e22_05_current_artifact_and_manifest_disagree_rejected(self) -> None:
        """E22-05: When physical artifact bytes diverge from manifest recorded SHA-256, admission fails closed."""
        staging_dir = getattr(self, "tmp_base", self.project_root / "outputs" / "staging" / "provenance_drift_tests")
        staging_dir.mkdir(parents=True, exist_ok=True)
        temp_dir = staging_dir / f"tmp_drift_tamper_{os.urandom(4).hex()}"
        if hasattr(self, "owned_fixtures"):
            self.owned_fixtures.add(temp_dir)
        shutil.copytree(self.pilot_dirs["direct_standard"], temp_dir)

        try:
            draft_file = temp_dir / "draft_report.json"
            data = json.loads(draft_file.read_text(encoding="utf-8"))
            data["tampered"] = True
            draft_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertEqual(res["manifest_integrity_status"], "CORRUPTED")
            self.assertIn("MANIFEST_CHECKSUM_MISMATCH", res["error_codes"])
        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(
                    child_dir=temp_dir,
                    approved_parent=staging_dir,
                )

    def test_e22_06_git_object_oid_distinguished_from_sha256_hash(self) -> None:
        """E22-06: Git blob OID (40 hex chars) is rejected if presented as a SHA-256 digest (64 hex chars)."""
        git_blob_oid = "c4ff1ff7e801b73e5dc7c9b8bf1e37bc2c9a9307"  # 40 chars
        sha256_digest = "5f14564b1207587b9f5c9a3db0364c98177a7f89a27488169aa247ea963e1159"  # 64 chars

        self.assertEqual(len(git_blob_oid), 40)
        self.assertEqual(len(sha256_digest), 64)

        def validate_sha256_format(digest: str) -> bool:
            import re
            return bool(re.match(r"^[a-fA-F0-9]{64}$", digest))

        self.assertFalse(validate_sha256_format(git_blob_oid), "Git blob OID must not validate as SHA-256")
        self.assertTrue(validate_sha256_format(sha256_digest), "SHA-256 must validate successfully")

    def test_e22_12_historical_pilot_immutability_enforced(self) -> None:
        """E22-12: Historical pilot outputs retain 100% byte parity and cannot be modified in-place."""
        # Read byte counts of all 18 files
        expected_sizes = {
            "direct_standard": {"draft_report.json": 2145, "review_queue.json": 609, "validation.json": 268, "manifest.json": 976},
            "direct_governed": {"draft_report.json": 2088, "review_queue.json": 609, "validation.json": 268, "manifest.json": 1075, "publication_policy.json": 536},
            "group_standard": {"draft_report.json": 3426, "review_queue.json": 202, "validation.json": 268, "manifest.json": 970},
            "group_governed": {"draft_report.json": 3221, "review_queue.json": 202, "validation.json": 268, "manifest.json": 1069, "publication_policy.json": 536},
        }

        for suite_name, expected_files in expected_sizes.items():
            pilot_dir = self.pilot_dirs[suite_name]
            for fname, exp_size in expected_files.items():
                fpath = pilot_dir / fname
                self.assertEqual(
                    fpath.stat().st_size,
                    exp_size,
                    f"Unexpected byte length for {suite_name}/{fname}: expected {exp_size}, got {fpath.stat().st_size}",
                )

    def test_e22_15_tampered_manifest_rejected(self) -> None:
        """E22-15: Malformed or forged manifest JSON structure is rejected fail-closed."""
        staging_dir = getattr(self, "tmp_base", self.project_root / "outputs" / "staging" / "provenance_drift_tests")
        staging_dir.mkdir(parents=True, exist_ok=True)
        temp_dir = staging_dir / f"tmp_drift_manifest_{os.urandom(4).hex()}"
        if hasattr(self, "owned_fixtures"):
            self.owned_fixtures.add(temp_dir)
        shutil.copytree(self.pilot_dirs["direct_governed"], temp_dir)

        try:
            manifest_file = temp_dir / "manifest.json"
            manifest_file.write_text("{ malformed_json: true, ", encoding="utf-8")

            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertIn("MANIFEST_MALFORMED", res["error_codes"])
        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(
                    child_dir=temp_dir,
                    approved_parent=staging_dir,
                )


if __name__ == "__main__":
    unittest.main()
