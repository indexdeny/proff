# -*- coding: utf-8 -*-
"""Human Review Architecture Contract & Default-Deny Verification Suite (Task TZ-0028).

Verifies the architectural integrity of the Human Review security model, ensuring:
- runtime_enabled remains false
- access_effect remains NONE
- default decision is DENY
- fail-closed behavior on missing identity, missing consent, expired tokens, replayed nonces
- zero elevation of DRAFT to FINAL
- opaque identifiers confer zero access rights
"""

from __future__ import annotations

import json
from pathlib import Path
import unittest


class TestReviewArchitectureContract(unittest.TestCase):
    """Test suite validating Human Review architecture contracts and security constraints."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.task_dir = (
            cls.project_root
            / "project_state"
            / "tasks"
            / "TZ-0028-human-review-security-scientific-methodology-gate"
        )
        cls.policy_json_path = cls.task_dir / "HUMAN_REVIEW_POLICY_MODEL.json"

        # Load policy JSON
        cls.assertTrue(
            cls.policy_json_path.exists(),
            f"Policy model JSON missing at {cls.policy_json_path}",
        )
        with open(cls.policy_json_path, "r", encoding="utf-8") as f:
            cls.policy_model = json.load(f)

    def test_e28_arc_01_policy_json_syntax_and_schema(self) -> None:
        """E28-ARC-01: Policy JSON parses cleanly and contains mandatory root sections."""
        self.assertIsInstance(self.policy_model, dict)
        self.assertEqual(self.policy_model.get("version"), "1.0.0")
        self.assertIn("architecture_invariants", self.policy_model)
        self.assertIn("policy_evaluation_engine", self.policy_model)
        self.assertIn("required_pdp_inputs", self.policy_model)
        self.assertIn("enforcement_policies", self.policy_model)
        self.assertIn("synthetic_evaluation_scenarios", self.policy_model)

    def test_e28_arc_02_runtime_enabled_is_strictly_false(self) -> None:
        """E28-ARC-02: runtime_enabled is false; operational authorization remains inactive."""
        invariants = self.policy_model["architecture_invariants"]
        self.assertFalse(invariants["runtime_enabled"])
        self.assertFalse(invariants["operational_pdp_present"])
        self.assertFalse(invariants["operational_pep_present"])
        self.assertEqual(invariants["credentials_minted"], 0)

    def test_e28_arc_03_access_effect_is_strictly_none(self) -> None:
        """E28-ARC-03: access_effect is permanently bound to NONE."""
        invariants = self.policy_model["architecture_invariants"]
        self.assertEqual(invariants["access_effect"], "NONE")

    def test_e28_arc_04_default_decision_is_deny(self) -> None:
        """E28-ARC-04: Default decision is DENY with DENY_OVERRIDES combining algorithm."""
        invariants = self.policy_model["architecture_invariants"]
        self.assertEqual(invariants["default_decision"], "DENY")
        engine = self.policy_model["policy_evaluation_engine"]
        self.assertEqual(engine["default_combining_algorithm"], "DENY_OVERRIDES")

    def test_e28_arc_05_missing_identity_evaluates_to_deny(self) -> None:
        """E28-ARC-05: Unverified or missing reviewer identity yields DENY with access_effect = NONE."""
        scenarios = {
            s["scenario_id"]: s for s in self.policy_model["synthetic_evaluation_scenarios"]
        }
        s1 = scenarios["SYN-SCENARIO-01-MISSING-IDENTITY"]
        self.assertEqual(s1["evaluated_decision"], "DENY")
        self.assertEqual(s1["resulting_access_effect"], "NONE")

    def test_e28_arc_06_missing_or_partial_consent_evaluates_to_deny(self) -> None:
        """E28-ARC-06: Missing participant consent yields fail-closed DENY."""
        scenarios = {
            s["scenario_id"]: s for s in self.policy_model["synthetic_evaluation_scenarios"]
        }
        s2 = scenarios["SYN-SCENARIO-02-PARTIAL-CONSENT"]
        self.assertEqual(s2["evaluated_decision"], "DENY")
        self.assertEqual(s2["resulting_access_effect"], "NONE")

    def test_e28_arc_07_expired_request_evaluates_to_deny(self) -> None:
        """E28-ARC-07: Expired review request yields fail-closed DENY."""
        scenarios = {
            s["scenario_id"]: s for s in self.policy_model["synthetic_evaluation_scenarios"]
        }
        s3 = scenarios["SYN-SCENARIO-03-EXPIRED-REQUEST"]
        self.assertEqual(s3["evaluated_decision"], "DENY")
        self.assertEqual(s3["resulting_access_effect"], "NONE")

    def test_e28_arc_08_replayed_nonce_evaluates_to_deny(self) -> None:
        """E28-ARC-08: Replayed request nonce yields fail-closed DENY."""
        scenarios = {
            s["scenario_id"]: s for s in self.policy_model["synthetic_evaluation_scenarios"]
        }
        s4 = scenarios["SYN-SCENARIO-04-REPLAYED-NONCE"]
        self.assertEqual(s4["evaluated_decision"], "DENY")
        self.assertEqual(s4["resulting_access_effect"], "NONE")

    def test_e28_arc_09_revoked_reviewer_evaluates_to_deny(self) -> None:
        """E28-ARC-09: Revoked reviewer public key yields fail-closed DENY."""
        scenarios = {
            s["scenario_id"]: s for s in self.policy_model["synthetic_evaluation_scenarios"]
        }
        s5 = scenarios["SYN-SCENARIO-05-REVOKED-REVIEWER"]
        self.assertEqual(s5["evaluated_decision"], "DENY")
        self.assertEqual(s5["resulting_access_effect"], "NONE")

    def test_e28_arc_10_future_eligible_scenario_retains_access_effect_none(self) -> None:
        """E28-ARC-10: Conceptual future-eligible scenario retains access_effect = NONE."""
        scenarios = {
            s["scenario_id"]: s for s in self.policy_model["synthetic_evaluation_scenarios"]
        }
        s6 = scenarios["SYN-SCENARIO-06-FUTURE-ELIGIBLE-CONCEPTUAL"]
        self.assertEqual(s6["resulting_access_effect"], "NONE")

    def test_e28_arc_11_report_status_permanently_draft_in_synthesis(self) -> None:
        """E28-ARC-11: Report status is locked to DRAFT; cannot be set to FINAL."""
        invariants = self.policy_model["architecture_invariants"]
        self.assertEqual(invariants["report_status"], "DRAFT")

    def test_e28_arc_12_review_status_permanently_pending(self) -> None:
        """E28-ARC-12: Review status is locked to PENDING; automated APPROVED is rejected."""
        invariants = self.policy_model["architecture_invariants"]
        self.assertEqual(invariants["review_status"], "PENDING")

    def test_e28_arc_13_opaque_id_conveys_zero_credential_entitlement(self) -> None:
        """E28-ARC-13: Presenting a valid report_id or queue_id conveys zero authorization."""
        required_inputs = self.policy_model["required_pdp_inputs"]
        self.assertIn("verified_reviewer_identity", required_inputs)
        self.assertIn("multi_party_consent_status", required_inputs)
        self.assertIn("revocation_list_status", required_inputs)
        # Possession of ID alone is not in the required inputs as an authorization grant
        self.assertNotIn("bearer_token", required_inputs)

    def test_e28_arc_14_zero_filesystem_access_rights_granted(self) -> None:
        """E28-ARC-14: No policy rule or scenario emits real OS filesystem access handles."""
        for policy in self.policy_model["enforcement_policies"]:
            self.assertEqual(policy["enforcement"], "FAIL_CLOSED")
        for scenario in self.policy_model["synthetic_evaluation_scenarios"]:
            self.assertEqual(scenario["resulting_access_effect"], "NONE")


if __name__ == "__main__":
    unittest.main()

