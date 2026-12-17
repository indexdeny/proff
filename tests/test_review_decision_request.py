# -*- coding: utf-8 -*-
"""Unit tests for Review Decision Request Draft-07 schema and contract integrity.

Covers:
- Edge Cases E19-20, E19-21, E19-22, E19-23
- Strict Draft-07 validation via native Ajv
- Schema-only contract safety:
  - authorization_status = NOT_VERIFIED
  - execution_status = NOT_EXECUTED
  - publication_effect = NONE
  - review_status = PENDING
  - report_status = DRAFT
  - review_required = True
  - additionalProperties = false (no reviewer signatures, timestamps, or execution actions)
"""

import copy
import json
import os
import pathlib
import subprocess
import unittest
from typing import Any, Dict, List, Tuple


class TestReviewDecisionRequest(unittest.TestCase):
    """Test suite for Review Decision Request schema and security constraints."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.schema_path = cls.project_root / "specifications" / "schemas" / "review_decision_request.schema.json"
        cls.fixture_path = cls.project_root / "tests" / "fixtures" / "evidence" / "synthetic_review_decision_request_valid.json"
        cls.node_path = r"<LOCAL_PYTHON_RUNTIME> IDE\resources\app\node_modules"

        # Verify prerequisite paths
        if not cls.schema_path.exists():
            raise FileNotFoundError(f"Schema not found: {cls.schema_path}")
        if not cls.fixture_path.exists():
            raise FileNotFoundError(f"Fixture not found: {cls.fixture_path}")

        # Load valid base fixture
        cls.valid_fixture = json.loads(cls.fixture_path.read_text(encoding="utf-8"))

    def _validate_with_ajv(self, instance_data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Validate instance with native Ajv Draft-07 engine via Node.js."""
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
        temp_dir = self.project_root / "outputs" / "reports"
        temp_dir.mkdir(parents=True, exist_ok=True)
        tmp_inst = temp_dir / f"tmp_req_val_{os.urandom(8).hex()}.json"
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
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, 0, f"Ajv subprocess failed: {proc.stderr}")
            res = json.loads(proc.stdout.strip())
            return res.get("isValid", False), res.get("errors", [])
        finally:
            if tmp_inst.exists():
                try:
                    tmp_inst.unlink()
                except OSError:
                    pass

    # =========================================================================
    # Valid Baseline Conformance
    # =========================================================================

    def test_valid_synthetic_request_passes_ajv(self) -> None:
        """Verify the canonical valid synthetic review decision request passes Ajv cleanly."""
        is_valid, errors = self._validate_with_ajv(self.valid_fixture)
        self.assertTrue(is_valid, f"Expected valid fixture to pass Ajv: {errors}")
        self.assertEqual(len(errors), 0)

    # =========================================================================
    # Required Fields & Version Constraints
    # =========================================================================

    def test_missing_required_fields_rejected(self) -> None:
        """Verify each required field cannot be omitted."""
        required_fields = [
            "contract_version",
            "request_id",
            "review_item_id",
            "related_report_id",
            "related_hypothesis_id",
            "review_queue_contract_version",
            "queue_id",
            "source_dataset_ref",
            "evidence_refs",
            "requested_action",
            "review_scope",
            "review_required",
            "evidence_availability",
            "authorization_status",
            "execution_status",
            "publication_effect",
            "review_status",
            "report_status",
        ]
        for field in required_fields:
            with self.subTest(missing_field=field):
                data = copy.deepcopy(self.valid_fixture)
                del data[field]
                is_valid, errors = self._validate_with_ajv(data)
                self.assertFalse(is_valid, f"Expected omission of '{field}' to fail Ajv validation.")
                self.assertTrue(any(field in err for err in errors))

    def test_unsupported_contract_version_rejected(self) -> None:
        """Verify contract_version must be exactly '1.0.0'."""
        for bad_ver in ["1.1.0", "2.0.0", "0.9.0", ""]:
            data = copy.deepcopy(self.valid_fixture)
            data["contract_version"] = bad_ver
            is_valid, _ = self._validate_with_ajv(data)
            self.assertFalse(is_valid, f"Contract version '{bad_ver}' must be rejected.")

    def test_unsupported_review_queue_contract_version_rejected(self) -> None:
        """Verify review_queue_contract_version must be exactly '1.1.0' (no legacy 1.0.0 requests)."""
        for bad_ver in ["1.0.0", "2.0.0", "1.2.0"]:
            data = copy.deepcopy(self.valid_fixture)
            data["review_queue_contract_version"] = bad_ver
            is_valid, _ = self._validate_with_ajv(data)
            self.assertFalse(is_valid, f"Review queue version '{bad_ver}' must be rejected.")

    # =========================================================================
    # ID Patterns & Prefix Validation
    # =========================================================================

    def test_invalid_request_id_pattern_rejected(self) -> None:
        """Verify request_id must match ^req_[a-fA-F0-9]{32}$."""
        for bad_id in ["req_123", "req_" + "g" * 32, "req_" + "1" * 31, "item_" + "1" * 32]:
            data = copy.deepcopy(self.valid_fixture)
            data["request_id"] = bad_id
            is_valid, _ = self._validate_with_ajv(data)
            self.assertFalse(is_valid, f"Malformed request_id '{bad_id}' must be rejected.")

    def test_invalid_review_item_id_pattern_rejected(self) -> None:
        """Verify review_item_id must match ^ritem_[a-fA-F0-9]{32}$."""
        for bad_id in ["item_12345", "ritem_" + "1" * 16, "ritem_" + "z" * 32]:
            data = copy.deepcopy(self.valid_fixture)
            data["review_item_id"] = bad_id
            is_valid, _ = self._validate_with_ajv(data)
            self.assertFalse(is_valid, f"Malformed review_item_id '{bad_id}' must be rejected.")

    def test_invalid_evidence_id_prefix_rejected(self) -> None:
        """E19-06: Unsupported evidence prefix (e.g. anc_...) must be rejected by schema."""
        data = copy.deepcopy(self.valid_fixture)
        data["evidence_refs"] = ["anc_c21de6b695ff94db"]
        is_valid, errors = self._validate_with_ajv(data)
        self.assertFalse(is_valid, "Legacy or unsupported prefix 'anc_' must be rejected.")

    # =========================================================================
    # Safety Constants & Anti-Tamper Enums (E19-20..E19-23)
    # =========================================================================

    def test_e19_20_empty_evidence_refs_rejected(self) -> None:
        """E19-20: Review Decision Request lacking evidence references is rejected fail-closed."""
        data = copy.deepcopy(self.valid_fixture)
        data["evidence_refs"] = []
        is_valid, errors = self._validate_with_ajv(data)
        self.assertFalse(is_valid, "Empty evidence_refs array must be rejected (minItems: 1).")

    def test_e19_21_human_approval_claims_rejected(self) -> None:
        """E19-21: Review Decision Request claiming human approval (review_status=APPROVED) is rejected."""
        # Test review_status = APPROVED
        data = copy.deepcopy(self.valid_fixture)
        data["review_status"] = "APPROVED"
        is_valid, _ = self._validate_with_ajv(data)
        self.assertFalse(is_valid, "review_status 'APPROVED' must be rejected (must be PENDING).")

        # Test authorization_status = AUTHORIZED
        data2 = copy.deepcopy(self.valid_fixture)
        data2["authorization_status"] = "AUTHORIZED"
        is_valid2, _ = self._validate_with_ajv(data2)
        self.assertFalse(is_valid2, "authorization_status 'AUTHORIZED' must be rejected (must be NOT_VERIFIED).")

    def test_e19_22_executed_decision_claims_rejected(self) -> None:
        """E19-22: Review Decision Request claiming executed decision is rejected fail-closed."""
        for bad_status in ["EXECUTED", "COMPLETED", "APPLIED", "IN_PROGRESS"]:
            data = copy.deepcopy(self.valid_fixture)
            data["execution_status"] = bad_status
            is_valid, _ = self._validate_with_ajv(data)
            self.assertFalse(is_valid, f"execution_status '{bad_status}' must be rejected (must be NOT_EXECUTED).")

        # publication_effect must be NONE
        for bad_effect in ["APPLIED", "ACCEPTED", "PUBLISHED", "MODIFIED"]:
            data = copy.deepcopy(self.valid_fixture)
            data["publication_effect"] = bad_effect
            is_valid, _ = self._validate_with_ajv(data)
            self.assertFalse(is_valid, f"publication_effect '{bad_effect}' must be rejected (must be NONE).")

    def test_e19_23_attempt_to_set_report_final_rejected(self) -> None:
        """E19-23: Attempt to claim report_status FINAL in review decision request is rejected."""
        for bad_status in ["FINAL", "PUBLISHED", "ACCEPTED", "VERIFIED"]:
            data = copy.deepcopy(self.valid_fixture)
            data["report_status"] = bad_status
            is_valid, _ = self._validate_with_ajv(data)
            self.assertFalse(is_valid, f"report_status '{bad_status}' must be rejected (must be DRAFT).")

    def test_review_required_must_be_true(self) -> None:
        """Verify review_required must be strictly true."""
        data = copy.deepcopy(self.valid_fixture)
        data["review_required"] = False
        is_valid, _ = self._validate_with_ajv(data)
        self.assertFalse(is_valid, "review_required=false must be rejected.")

    # =========================================================================
    # Additional Properties Hardening (No Execution / Signatures in Request)
    # =========================================================================

    def test_additional_properties_forbidden(self) -> None:
        """Verify schema rejects unauthorized fields like reviewer signatures or decisions."""
        forbidden_payloads = [
            {"decision": "APPROVE"},
            {"reviewer_id": "human_reviewer_01"},
            {"reviewer_signature": "sig_abc123"},
            {"decision_timestamp": "2026-11-12T18:00:00Z"},
            {"candidate_text": "Speculative text leak"},
            {"notes": "Looks good to me"},
        ]
        for payload in forbidden_payloads:
            with self.subTest(forbidden_field=list(payload.keys())[0]):
                data = copy.deepcopy(self.valid_fixture)
                data.update(payload)
                is_valid, errors = self._validate_with_ajv(data)
                self.assertFalse(is_valid, f"Injected unauthorized property {list(payload.keys())} must fail Ajv validation.")
                self.assertTrue(any("additional" in err.lower() for err in errors))


if __name__ == "__main__":
    unittest.main()
