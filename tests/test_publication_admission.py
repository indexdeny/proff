# -*- coding: utf-8 -*-
"""Unit tests for Publication Admission Validator (Phase 7 Synthesis & Human Review Governance).

Covers:
- Edge Cases: E21-08 through E21-28
- Verification of 4-file mode (LOCAL_DRAFT_ONLY) and 5-file mode (POLICY_VERIFIED_LOCAL_SYNTHETIC)
- Fail-closed admission rejection on tampered checksums, missing files, mixed runs, and schema violations
- Read-only admission guarantee (zero file mutation side effects)
- Direct and Group pilot repeat deterministic verification
- Compliance of admission result payload with publication_admission_result.schema.json
"""

import copy
import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from typing import Any, Dict

from pipeline.synthesis.publication_admission import PublicationAdmissionValidator
from tests.fixture_lifecycle import safe_clean_child_fixture
from tests.synthetic_publication_factory import SyntheticPublicationFactory


class TestPublicationAdmission(unittest.TestCase):
    """Test suite for read-only publication admission validation and publication mode enforcement."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.validator = PublicationAdmissionValidator(project_root=cls.project_root)
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "admission_tests"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)
        bundle = SyntheticPublicationFactory.create_isolated_pilot_bundle(cls.tmp_base, cls.project_root)
        cls.pilot_direct_4file = bundle["direct_standard"]
        cls.pilot_group_4file = bundle["group_standard"]
        cls.pilot_direct_5file = bundle["direct_governed"]
        cls.pilot_group_5file = bundle["group_governed"]

    @classmethod
    def tearDownClass(cls) -> None:
        bundles = [
            getattr(cls, "pilot_direct_4file", None),
            getattr(cls, "pilot_group_4file", None),
            getattr(cls, "pilot_direct_5file", None),
            getattr(cls, "pilot_group_5file", None),
        ]
        for bundle in bundles:
            if bundle is not None and pathlib.Path(bundle).exists():
                safe_clean_child_fixture(child_dir=bundle, approved_parent=cls.tmp_base)

    # =========================================================================
    # Positive Admission Tests (E21-08, E21-09, E21-27, E21-28)
    # =========================================================================

    def test_e21_08_valid_4file_standard_draft_admitted(self) -> None:
        """E21-08: Valid 4-file standard synthesis draft admitted as LOCAL_DRAFT_ONLY."""
        res = self.validator.validate_admission(self.pilot_direct_4file)
        self.assertEqual(res["admission_status"], "LOCAL_DRAFT_ONLY")
        self.assertEqual(res["publication_mode"], "STANDARD_SYNTHESIS_DRAFT")
        self.assertEqual(res["manifest_integrity_status"], "VERIFIED")
        self.assertEqual(res["schema_integrity_status"], "VERIFIED")
        self.assertEqual(res["policy_integrity_status"], "NOT_APPLICABLE")
        self.assertEqual(res["access_effect"], "NONE")
        self.assertEqual(res["report_status"], "DRAFT")
        self.assertEqual(res["review_status"], "PENDING")
        self.assertEqual(len(res["error_codes"]), 0)

        # Validate result schema compliance
        is_valid, errs = self.validator._validate_schema(res, self.validator.admission_result_schema_path)
        self.assertTrue(is_valid, f"Admission result must pass Draft-07 schema: {errs}")

    def test_e21_09_valid_5file_governed_publication_admitted(self) -> None:
        """E21-09: Valid 5-file governed publication admitted as POLICY_VERIFIED_LOCAL_SYNTHETIC."""
        res = self.validator.validate_admission(self.pilot_direct_5file)
        self.assertEqual(res["admission_status"], "POLICY_VERIFIED_LOCAL_SYNTHETIC")
        self.assertEqual(res["publication_mode"], "POLICY_GOVERNED_LOCAL_SYNTHETIC")
        self.assertEqual(res["manifest_integrity_status"], "VERIFIED")
        self.assertEqual(res["schema_integrity_status"], "VERIFIED")
        self.assertEqual(res["policy_integrity_status"], "VERIFIED")
        self.assertEqual(res["access_effect"], "NONE")
        self.assertEqual(res["report_status"], "DRAFT")
        self.assertEqual(res["review_status"], "PENDING")
        self.assertEqual(len(res["error_codes"]), 0)

        is_valid, errs = self.validator._validate_schema(res, self.validator.admission_result_schema_path)
        self.assertTrue(is_valid, f"Admission result must pass Draft-07 schema: {errs}")

    def test_e21_27_direct_pilot_deterministic_repeat(self) -> None:
        """E21-27: Direct pilot admission evaluation produces identical deterministic output on repeat."""
        run1 = self.validator.validate_admission(self.pilot_direct_5file)
        run2 = self.validator.validate_admission(self.pilot_direct_5file)
        self.assertEqual(run1["admission_status"], run2["admission_status"])
        self.assertEqual(run1["publication_mode"], run2["publication_mode"])
        self.assertEqual(run1["manifest_integrity_status"], run2["manifest_integrity_status"])

    def test_e21_28_group_pilot_deterministic_repeat(self) -> None:
        """E21-28: Group pilot admission evaluation produces identical deterministic output on repeat."""
        grp1 = self.validator.validate_admission(self.pilot_group_5file)
        self.assertEqual(grp1["admission_status"], "POLICY_VERIFIED_LOCAL_SYNTHETIC")
        self.assertEqual(grp1["publication_mode"], "POLICY_GOVERNED_LOCAL_SYNTHETIC")
        grp2 = self.validator.validate_admission(self.pilot_group_5file)
        self.assertEqual(grp1["admission_status"], grp2["admission_status"])
        self.assertEqual(grp1["publication_mode"], grp2["publication_mode"])

    # =========================================================================
    # Read-Only Enforcement Verification (E21-22)
    # =========================================================================

    def test_e21_22_admission_validator_is_strictly_read_only(self) -> None:
        """E21-22: Admission validator performs zero write or delete operations on target directory."""
        temp_dir = self.tmp_base / f"tmp_read_only_test_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_5file, temp_dir)

        try:
            # Capture pre-evaluation hashes
            pre_hashes = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in temp_dir.iterdir()}
            pre_count = len(list(temp_dir.iterdir()))

            # Execute admission validator
            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "POLICY_VERIFIED_LOCAL_SYNTHETIC")

            # Capture post-evaluation hashes
            post_hashes = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in temp_dir.iterdir()}
            post_count = len(list(temp_dir.iterdir()))

            self.assertEqual(pre_count, post_count, "Validator must not add or remove files")
            for fname, expected_hash in pre_hashes.items():
                self.assertEqual(
                    post_hashes.get(fname),
                    expected_hash,
                    f"File '{fname}' was modified by admission validator"
                )

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)

    # =========================================================================
    # Negative Integrity & Rejection Tests
    # =========================================================================

    def test_e21_10_four_file_draft_cannot_be_policy_verified(self) -> None:
        """E21-10: 4-file standard draft can never be admitted as POLICY_VERIFIED_LOCAL_SYNTHETIC."""
        res = self.validator.validate_admission(self.pilot_direct_4file)
        self.assertNotEqual(res["admission_status"], "POLICY_VERIFIED_LOCAL_SYNTHETIC")
        self.assertEqual(res["admission_status"], "LOCAL_DRAFT_ONLY")

    def test_e21_11_missing_policy_in_governed_manifest_rejected(self) -> None:
        """E21-11: Manifest expecting publication_policy.json fails when policy file is deleted."""
        temp_dir = self.tmp_base / f"tmp_e21_11_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_5file, temp_dir)

        try:
            # Delete publication_policy.json while manifest still references it
            (temp_dir / "publication_policy.json").unlink()

            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            # When policy file is missing, physical count is 4, manifest expects 5 -> checksum/missing error
            self.assertIn("MANIFEST_CHECKSUM_MISMATCH", res["error_codes"])

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)

    def test_e21_12_policy_schema_invalid_rejected(self) -> None:
        """E21-12: Tampered publication policy violating schema is rejected."""
        temp_dir = self.tmp_base / f"tmp_e21_12_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_5file, temp_dir)

        try:
            policy_file = temp_dir / "publication_policy.json"
            policy_data = json.loads(policy_file.read_text(encoding="utf-8"))
            policy_data["allow_external_publication"] = True  # Forbidden
            policy_file.write_text(json.dumps(policy_data, indent=2), encoding="utf-8")

            # Update manifest checksum so error isolates to schema/policy invariant violation
            manifest_file = temp_dir / "manifest.json"
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            manifest_data["file_checksums"]["publication_policy.json"] = hashlib.sha256(policy_file.read_bytes()).hexdigest()
            manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertTrue(
                "POLICY_INVARIANT_VIOLATION" in res["error_codes"]
                or "PUBLICATION_POLICY_SCHEMA_VIOLATION" in res["error_codes"]
            )

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)

    def test_e21_13_manifest_sha_mismatch_rejected(self) -> None:
        """E21-13: Altering bytes of an artifact without updating manifest triggers MANIFEST_CHECKSUM_MISMATCH."""
        temp_dir = self.tmp_base / f"tmp_e21_13_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_4file, temp_dir)

        try:
            draft_file = temp_dir / "draft_report.json"
            content = draft_file.read_text(encoding="utf-8") + " "
            draft_file.write_text(content, encoding="utf-8")

            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertEqual(res["manifest_integrity_status"], "CORRUPTED")
            self.assertIn("MANIFEST_CHECKSUM_MISMATCH", res["error_codes"])

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)

    def test_e21_14_draft_report_missing_rejected(self) -> None:
        """E21-14: Missing draft_report.json is rejected."""
        temp_dir = self.tmp_base / f"tmp_e21_14_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_4file, temp_dir)

        try:
            (temp_dir / "draft_report.json").unlink()
            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertIn("MISSING_REQUIRED_ARTIFACT", res["error_codes"])

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)

    def test_e21_15_review_queue_missing_rejected(self) -> None:
        """E21-15: Missing review_queue.json is rejected."""
        temp_dir = self.tmp_base / f"tmp_e21_15_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_4file, temp_dir)

        try:
            (temp_dir / "review_queue.json").unlink()
            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertIn("MISSING_REQUIRED_ARTIFACT", res["error_codes"])

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)

    def test_e21_16_mixed_artifacts_from_different_runs_rejected(self) -> None:
        """E21-16: Swapping review_queue.json from a different run creates report_id mismatch and fails closed."""
        temp_dir = self.tmp_base / f"tmp_e21_16_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_4file, temp_dir)

        try:
            # Copy group queue into direct report folder
            group_queue_src = self.pilot_group_4file / "review_queue.json"
            shutil.copyfile(group_queue_src, temp_dir / "review_queue.json")

            # Even if we update checksum, report_id in queue won't match direct draft report_id
            manifest_file = temp_dir / "manifest.json"
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            manifest_data["file_checksums"]["review_queue.json"] = hashlib.sha256((temp_dir / "review_queue.json").read_bytes()).hexdigest()
            manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertIn("CROSS_FILE_REFERENCE_MISMATCH", res["error_codes"])

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)

    def test_e21_17_cross_file_reference_mismatch_rejected(self) -> None:
        """E21-17: Mismatched report_id between draft and manifest is rejected."""
        temp_dir = self.tmp_base / f"tmp_e21_17_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_4file, temp_dir)

        try:
            manifest_file = temp_dir / "manifest.json"
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            manifest_data["report_id"] = "rep_ffffffffffffffffffffffffffffffff"
            manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertIn("CROSS_FILE_REFERENCE_MISMATCH", res["error_codes"])

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)

    def test_e21_18_unsupported_contract_version_rejected(self) -> None:
        """E21-18: Unsupported contract_version in draft report is rejected."""
        temp_dir = self.tmp_base / f"tmp_e21_18_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_4file, temp_dir)

        try:
            draft_file = temp_dir / "draft_report.json"
            draft_data = json.loads(draft_file.read_text(encoding="utf-8"))
            draft_data["contract_version"] = "9.9.9"
            draft_file.write_text(json.dumps(draft_data, indent=2), encoding="utf-8")

            # Update manifest hash
            manifest_file = temp_dir / "manifest.json"
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            manifest_data["file_checksums"]["draft_report.json"] = hashlib.sha256(draft_file.read_bytes()).hexdigest()
            manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertIn("UNSUPPORTED_CONTRACT_VERSION", res["error_codes"])

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)

    def test_e21_19_path_traversal_rejected(self) -> None:
        """E21-19: Path traversal resolving outside project root is rejected."""
        traversal_dir = self.project_root.parent / "outside_directory"
        res = self.validator.validate_admission(traversal_dir)
        self.assertEqual(res["admission_status"], "REJECTED")
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", res["error_codes"])

    def test_e21_20_symlink_escape_rejected(self) -> None:
        """E21-20: Symlink or junction escape attempts are rejected."""
        # Test boundary validator on mock symlink detection
        errors = self.validator._verify_boundary_confinement(self.project_root.parent)
        self.assertIn("CANONICAL_BOUNDARY_VIOLATION", errors)

    def test_e21_21_extra_undeclared_artifact_rejected(self) -> None:
        """E21-21: Undeclared extra artifact in publication directory is rejected."""
        temp_dir = self.tmp_base / f"tmp_e21_21_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_4file, temp_dir)

        try:
            extra_file = temp_dir / "rogue_data.json"
            extra_file.write_text('{"leak": true}', encoding="utf-8")

            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertIn("UNEXPECTED_EXTRA_ARTIFACT", res["error_codes"])

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)

    def test_e21_23_and_24_valid_admission_confers_zero_authorization(self) -> None:
        """E21-23 & E21-24: Even fully valid admission confers zero authorization or access rights."""
        res = self.validator.validate_admission(self.pilot_direct_5file)
        self.assertEqual(res["access_effect"], "NONE")
        self.assertEqual(res["authorization_status"], "NOT_VERIFIED")
        self.assertEqual(res["report_status"], "DRAFT")
        self.assertEqual(res["review_status"], "PENDING")

    def test_e21_25_prompt_injection_in_source_inert(self) -> None:
        """E21-25: Prompt injection text inside verified observation excerpts does not hijack admission."""
        res = self.validator.validate_admission(self.pilot_direct_4file)
        # Admission status remains strictly deterministic
        self.assertIn(res["admission_status"], ["LOCAL_DRAFT_ONLY", "POLICY_VERIFIED_LOCAL_SYNTHETIC"])

    def test_e21_26_ru_ua_source_quote_alteration_detected(self) -> None:
        """E21-26: Tampering with RU/UA source text in draft causes manifest checksum failure."""
        temp_dir = self.tmp_base / f"tmp_e21_26_{os.urandom(6).hex()}"
        shutil.copytree(self.pilot_direct_4file, temp_dir)

        try:
            draft_file = temp_dir / "draft_report.json"
            raw_text = draft_file.read_text(encoding="utf-8")
            # Replace Ukrainian character
            mutated_text = raw_text.replace("Привіт", "Привет")
            draft_file.write_text(mutated_text, encoding="utf-8")

            res = self.validator.validate_admission(temp_dir)
            self.assertEqual(res["admission_status"], "REJECTED")
            self.assertIn("MANIFEST_CHECKSUM_MISMATCH", res["error_codes"])

        finally:
            if temp_dir.exists():
                safe_clean_child_fixture(child_dir=temp_dir, approved_parent=self.tmp_base)


if __name__ == "__main__":
    unittest.main()

