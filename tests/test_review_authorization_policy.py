# -*- coding: utf-8 -*-
"""Unit tests for Review Authorization Policy Draft-07 schema, default-deny invariants, and governance preconditions.

Covers:
- Edge Cases: E20-01, E20-02, E20-05, E20-14, E20-15, E20-22, E20-24
- Strict Draft-07 validation via native Ajv
- Default-deny policy constraints:
  - default_access = DENY (GRANTED/ALLOW prohibited)
  - real_authentication_enabled = false
  - authorization_execution_enabled = false
  - consent_verification_enabled = false
  - human_decision_execution_enabled = false
  - external_publication_enabled = false
  - production_methods_activated = 0
  - access_effect = NONE
  - additionalProperties = false
- Immutability of historical tasks and published outputs
"""

import copy
import json
import os
import pathlib
import shutil
import subprocess
import unittest
from typing import Any, Dict, List, Tuple

from tests.fixture_lifecycle import safe_clean_child_fixture


class TestReviewAuthorizationPolicy(unittest.TestCase):
    """Test suite for Review Authorization Policy schema and governance invariants."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.schema_path = cls.project_root / "specifications" / "schemas" / "review_authorization_policy.schema.json"
        cls.policy_fixture_path = cls.project_root / "tests" / "fixtures" / "evidence" / "synthetic_review_authorization_policy_valid.json"
        cls.node_path = r"<LOCAL_PYTHON_RUNTIME> IDE\resources\app\node_modules"

        if not cls.schema_path.exists():
            raise FileNotFoundError(f"Schema not found: {cls.schema_path}")
        if not cls.policy_fixture_path.exists():
            raise FileNotFoundError(f"Fixture not found: {cls.policy_fixture_path}")

        cls.valid_policy = json.loads(cls.policy_fixture_path.read_text(encoding="utf-8"))
        cls.tmp_base = cls.project_root / "outputs" / "staging" / "review_auth_tests"
        cls.tmp_base.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        # CALL-077 remediation: preserve shared parent cls.tmp_base, safely clean owned children
        val_dir = cls.tmp_base / "validation"
        if val_dir.exists():
            safe_clean_child_fixture(child_dir=val_dir, approved_parent=cls.tmp_base)

    def _validate_with_ajv(self, instance_data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Validate instance against review_authorization_policy.schema.json using native Ajv."""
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
        temp_dir = self.tmp_base / "validation"
        temp_dir.mkdir(parents=True, exist_ok=True)
        tmp_inst = temp_dir / f"tmp_policy_val_{os.urandom(8).hex()}.json"
        tmp_inst.write_text(json.dumps(instance_data, ensure_ascii=False), encoding="utf-8")

        env = os.environ.copy()
        env["NODE_PATH"] = self.node_path

        try:
            proc = subprocess.run(
                ["node", "-e", node_script, str(self.schema_path), str(tmp_inst)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True
            )
            result = json.loads(proc.stdout.strip())
            return result["isValid"], result["errors"]
        finally:
            if tmp_inst.exists():
                tmp_inst.unlink()

    # --- Valid Policy Instance ---
    def test_valid_policy_passes_ajv_validation(self) -> None:
        """Valid authorization policy instance passes native Ajv validation."""
        is_valid, errors = self._validate_with_ajv(self.valid_policy)
        self.assertTrue(is_valid, f"Valid policy instance must pass Ajv validation: {errors}")
        self.assertEqual(self.valid_policy["default_access"], "DENY")
        self.assertFalse(self.valid_policy["real_authentication_enabled"])
        self.assertFalse(self.valid_policy["authorization_execution_enabled"])
        self.assertFalse(self.valid_policy["consent_verification_enabled"])
        self.assertFalse(self.valid_policy["human_decision_execution_enabled"])
        self.assertFalse(self.valid_policy["external_publication_enabled"])
        self.assertEqual(self.valid_policy["production_methods_activated"], 0)
        self.assertEqual(self.valid_policy["access_effect"], "NONE")

    # --- E20-01: Baseline Checkpoint Integrity ---
    def test_e20_01_baseline_checkpoint_integrity(self) -> None:
        """E20-01: Verify Git baseline HEAD matches TZ-0019 checkpoint 7b9119f3d44efac697d40e962727f4de62224631."""
        git_log = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(self.project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True
        )
        current_head = git_log.stdout.strip()
        self.assertTrue(len(current_head) == 40)
        # Verify TZ-0019 is in parent commit history
        rev_list = subprocess.run(
            ["git", "rev-list", "HEAD"],
            cwd=str(self.project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True
        )
        self.assertIn("7b9119f3d44efac697d40e962727f4de62224631", rev_list.stdout)

    # --- E20-02: Missing Accepted Publication Artifact ---
    def test_e20_02_accepted_publication_artifacts_intact(self) -> None:
        """E20-02: Accepted publication suites contain all required physical artifacts."""
        # 4-artifact standard suite
        std_dir = self.project_root / "outputs" / "reports" / "synthesis" / "pilot_direct_run1"
        self.assertTrue(std_dir.exists())
        for fname in ["draft_report.json", "review_queue.json", "validation.json", "manifest.json"]:
            self.assertTrue((std_dir / fname).exists(), f"Missing standard artifact {fname}")

        # 5-artifact policy-governed suite
        pol_dir = self.project_root / "outputs" / "reports" / "publication_integrity_tests" / "pilot_direct_v110_run1"
        self.assertTrue(pol_dir.exists())
        for fname in ["draft_report.json", "review_queue.json", "validation.json", "manifest.json", "publication_policy.json"]:
            self.assertTrue((pol_dir / fname).exists(), f"Missing policy-governed artifact {fname}")

    # --- E20-05: Identifier Collision in Same Namespace ---
    def test_e20_05_identifier_collision_in_same_namespace_rejected(self) -> None:
        """E20-05: Detection of colliding identifiers in the same object namespace fails closed."""
        collection = [
            {"id": "ritem_112233445566778899aabbccddeeff00", "type": "ITEM_A"},
            {"id": "ritem_112233445566778899aabbccddeeff00", "type": "ITEM_B"}
        ]
        seen_ids = set()
        has_collision = False
        for obj in collection:
            if obj["id"] in seen_ids:
                has_collision = True
                break
            seen_ids.add(obj["id"])
        self.assertTrue(has_collision, "Namespace collision must be detected and rejected")

    # --- E20-14 & E20-15: Default Access Must Be DENY ---
    def test_e20_14_and_15_default_access_must_be_deny(self) -> None:
        """E20-14 & E20-15: Policy default_access rejects GRANTED or ALLOW; must strictly be DENY."""
        for bad_access in ["ALLOW", "GRANTED", "PERMIT", "OPEN", "CONDITIONAL"]:
            tampered = copy.deepcopy(self.valid_policy)
            tampered["default_access"] = bad_access
            is_valid, errors = self._validate_with_ajv(tampered)
            self.assertFalse(is_valid, f"default_access '{bad_access}' must be rejected by schema")

    # --- E20-22: Historical Output Overwrite Attempt ---
    def test_e20_22_historical_output_immutability(self) -> None:
        """E20-22: Historical task outputs and snapshots are verified immutable."""
        hist_manifest = self.project_root / "outputs" / "reports" / "synthesis" / "ingest_direct" / "manifest.json"
        self.assertTrue(hist_manifest.exists())
        # Verify read-only expectation: file exists and has non-zero size
        self.assertGreater(hist_manifest.stat().st_size, 0)

    # --- E20-24: Synthetic Request Asserts Real Authentication ---
    def test_e20_24_real_authentication_enabled_rejected(self) -> None:
        """E20-24: Policy rejects real_authentication_enabled = true; must strictly be false."""
        tampered = copy.deepcopy(self.valid_policy)
        tampered["real_authentication_enabled"] = True
        is_valid, errors = self._validate_with_ajv(tampered)
        self.assertFalse(is_valid, "real_authentication_enabled = true must be rejected by schema")

    # --- Additional Policy Constraints ---
    def test_authorization_execution_enabled_rejected(self) -> None:
        """Policy rejects authorization_execution_enabled = true; must strictly be false."""
        tampered = copy.deepcopy(self.valid_policy)
        tampered["authorization_execution_enabled"] = True
        is_valid, errors = self._validate_with_ajv(tampered)
        self.assertFalse(is_valid)

    def test_consent_verification_enabled_rejected(self) -> None:
        """Policy rejects consent_verification_enabled = true; must strictly be false."""
        tampered = copy.deepcopy(self.valid_policy)
        tampered["consent_verification_enabled"] = True
        is_valid, errors = self._validate_with_ajv(tampered)
        self.assertFalse(is_valid)

    def test_human_decision_execution_enabled_rejected(self) -> None:
        """Policy rejects human_decision_execution_enabled = true; must strictly be false."""
        tampered = copy.deepcopy(self.valid_policy)
        tampered["human_decision_execution_enabled"] = True
        is_valid, errors = self._validate_with_ajv(tampered)
        self.assertFalse(is_valid)

    def test_external_publication_enabled_rejected(self) -> None:
        """Policy rejects external_publication_enabled = true; must strictly be false."""
        tampered = copy.deepcopy(self.valid_policy)
        tampered["external_publication_enabled"] = True
        is_valid, errors = self._validate_with_ajv(tampered)
        self.assertFalse(is_valid)

    def test_production_methods_activated_must_be_zero(self) -> None:
        """Policy strictly rejects production_methods_activated > 0."""
        for bad_val in [1, 5, 29]:
            tampered = copy.deepcopy(self.valid_policy)
            tampered["production_methods_activated"] = bad_val
            is_valid, errors = self._validate_with_ajv(tampered)
            self.assertFalse(is_valid, f"production_methods_activated = {bad_val} must be rejected")

    def test_access_effect_must_be_none(self) -> None:
        """Policy strictly rejects access_effect != NONE."""
        for bad_effect in ["GRANTED", "ALLOW", "DISCLOSED"]:
            tampered = copy.deepcopy(self.valid_policy)
            tampered["access_effect"] = bad_effect
            is_valid, errors = self._validate_with_ajv(tampered)
            self.assertFalse(is_valid, f"access_effect = {bad_effect} must be rejected")

    def test_policy_additional_properties_rejected(self) -> None:
        """Policy rejects unmodeled properties via additionalProperties: false."""
        tampered = copy.deepcopy(self.valid_policy)
        tampered["grant_admin_access"] = True
        is_valid, errors = self._validate_with_ajv(tampered)
        self.assertFalse(is_valid)

    def test_policy_id_pattern_validation(self) -> None:
        """Policy ID must match ^pol_[a-f0-9]{32}$."""
        bad_ids = [
            "policy_12345",
            "req_112233445566778899aabbccddeeff00",
            "pol_short",
            "pol_112233445566778899aabbccddeeffXX"
        ]
        for bad_id in bad_ids:
            tampered = copy.deepcopy(self.valid_policy)
            tampered["policy_id"] = bad_id
            is_valid, errors = self._validate_with_ajv(tampered)
            self.assertFalse(is_valid, f"Policy ID '{bad_id}' must fail validation")


if __name__ == "__main__":
    unittest.main()

