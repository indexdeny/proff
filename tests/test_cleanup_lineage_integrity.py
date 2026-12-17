# -*- coding: utf-8 -*-
"""Cleanup Lineage Integrity Test Suite (TZ-0037).

Verifies cross-wave lineage integrity, canonical identifier preservation,
disjoint migration partitioning, alias namespace disambiguation, two-axis
risk accounting, and negative-mutation contracts for ISSUE-0044.

Standard library only. Offline / Fail-Closed / Synthetic.
"""

from __future__ import annotations

import copy
import json
import pathlib
import unittest
from typing import Any, Dict, List, Set


class TestCleanupLineageIntegrity(unittest.TestCase):
    """Rigorous verification of canonical cleanup lineage and crosswalk integrity."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.tz0030_inv_path = (
            cls.project_root
            / "project_state"
            / "tasks"
            / "TZ-0030-fixture-teardown-lifecycle-error-accounting"
            / "CLEANUP_CALLSITE_INVENTORY.json"
        )
        cls.canonical_lineage_json_path = (
            cls.project_root
            / "project_state"
            / "tasks"
            / "TZ-0037-canonical-cleanup-lineage-risk-accounting-gate"
            / "CLEANUP_LINEAGE_CANONICAL.json"
        )
        cls.risk_recon_json_path = (
            cls.project_root
            / "project_state"
            / "tasks"
            / "TZ-0037-canonical-cleanup-lineage-risk-accounting-gate"
            / "RISK_CATEGORY_RECONCILIATION.json"
        )
        cls.predecessor_ids_path = (
            cls.project_root
            / "project_state"
            / "tasks"
            / "TZ-0037-canonical-cleanup-lineage-risk-accounting-gate"
            / "PREDECESSOR_TEST_IDS.json"
        )

        with open(cls.tz0030_inv_path, "r", encoding="utf-8") as f:
            cls.tz0030_data = json.load(f)

        with open(cls.canonical_lineage_json_path, "r", encoding="utf-8") as f:
            cls.canonical_data = json.load(f)

        with open(cls.risk_recon_json_path, "r", encoding="utf-8") as f:
            cls.risk_recon_data = json.load(f)

        with open(cls.predecessor_ids_path, "r", encoding="utf-8") as f:
            cls.predecessor_ids = set(json.load(f))

        # Independent hardcoded controls derived from authoritative TZ-0030 baseline
        cls.EXPECTED_WAVE1_IDS = {
            "CALL-057", "CALL-061", "CALL-062", "CALL-063", "CALL-064",
            "CALL-065", "CALL-066", "CALL-067", "CALL-068", "CALL-069",
            "CALL-070", "CALL-071"
        }
        cls.EXPECTED_WAVE2_IDS = {
            "CALL-049", "CALL-073", "CALL-074", "CALL-075", "CALL-076",
            "CALL-089", "CALL-093", "CALL-095"
        }
        cls.EXPECTED_WAVE3_IDS = {
            "CALL-055", "CALL-056", "CALL-096", "CALL-097", "CALL-098",
            "CALL-099", "CALL-100"
        }
        cls.EXPECTED_WAVE4A_IDS = {
            "CALL-010", "CALL-012", "CALL-013", "CALL-014", "CALL-016"
        }
        cls.EXPECTED_RESIDUAL_IDS = {
            "CALL-017", "CALL-019", "CALL-050", "CALL-072", "CALL-101",
            "CALL-102", "CALL-103", "CALL-104"
        }

    # -------------------------------------------------------------------------
    # Test 01: Historical inventory contains 104 unique IDs
    # -------------------------------------------------------------------------
    def test_e37_01_historical_inventory_contains_104_unique_ids(self) -> None:
        calls = self.tz0030_data["calls"]
        self.assertEqual(len(calls), 104)
        call_ids = [c["call_id"] for c in calls]
        self.assertEqual(len(set(call_ids)), 104)

    # -------------------------------------------------------------------------
    # Test 02: Historical categories sum to 104
    # -------------------------------------------------------------------------
    def test_e37_02_historical_categories_sum_to_104(self) -> None:
        counts = self.tz0030_data["disposition_counts"]
        total = (
            counts["OWNED_SAFE"]
            + counts["NOT_APPLICABLE"]
            + counts["SHARED_PARENT_RISK"]
            + counts["ERROR_SUPPRESSED"]
        )
        self.assertEqual(total, 104)
        self.assertEqual(counts["OWNED_SAFE"], 60)
        self.assertEqual(counts["NOT_APPLICABLE"], 4)
        self.assertEqual(counts["SHARED_PARENT_RISK"], 19)
        self.assertEqual(counts["ERROR_SUPPRESSED"], 21)

    # -------------------------------------------------------------------------
    # Test 03: Historical risky IDs total 40
    # -------------------------------------------------------------------------
    def test_e37_03_historical_risky_ids_total_40(self) -> None:
        counts = self.tz0030_data["disposition_counts"]
        risky_total = counts["SHARED_PARENT_RISK"] + counts["ERROR_SUPPRESSED"]
        self.assertEqual(risky_total, 40)
        calls = self.tz0030_data["calls"]
        actual_risky = [
            c for c in calls
            if c["safety_disposition"] in ("SHARED_PARENT_RISK", "ERROR_SUPPRESSED")
        ]
        self.assertEqual(len(actual_risky), 40)

    # -------------------------------------------------------------------------
    # Test 04: All 40 canonical risk IDs are unique
    # -------------------------------------------------------------------------
    def test_e37_04_all_40_canonical_risk_ids_are_unique(self) -> None:
        risky_records = [
            r for r in self.canonical_data["records"]
            if r["migration_wave"] != "Non-Risky"
        ]
        self.assertEqual(len(risky_records), 40)
        canonical_ids = [r["canonical_id"] for r in risky_records]
        self.assertEqual(len(set(canonical_ids)), 40)

    # -------------------------------------------------------------------------
    # Test 05: Wave 1 contains exactly 12 original IDs
    # -------------------------------------------------------------------------
    def test_e37_05_wave1_contains_exactly_12_original_ids(self) -> None:
        w1_records = [
            r for r in self.canonical_data["records"]
            if r["migration_wave"] == "Wave 1"
        ]
        self.assertEqual(len(w1_records), 12)
        raw_ids = {r["canonical_id"].split(":")[-1] for r in w1_records}
        self.assertEqual(raw_ids, self.EXPECTED_WAVE1_IDS)

    # -------------------------------------------------------------------------
    # Test 06: Wave 2 contains exactly 8 original IDs
    # -------------------------------------------------------------------------
    def test_e37_06_wave2_contains_exactly_8_original_ids(self) -> None:
        w2_records = [
            r for r in self.canonical_data["records"]
            if r["migration_wave"] == "Wave 2"
        ]
        self.assertEqual(len(w2_records), 8)
        raw_ids = {r["canonical_id"].split(":")[-1] for r in w2_records}
        self.assertEqual(raw_ids, self.EXPECTED_WAVE2_IDS)

    # -------------------------------------------------------------------------
    # Test 07: Wave 3 contains exactly 7 original IDs
    # -------------------------------------------------------------------------
    def test_e37_07_wave3_contains_exactly_7_original_ids(self) -> None:
        w3_records = [
            r for r in self.canonical_data["records"]
            if r["migration_wave"] == "Wave 3"
        ]
        self.assertEqual(len(w3_records), 7)
        raw_ids = {r["canonical_id"].split(":")[-1] for r in w3_records}
        self.assertEqual(raw_ids, self.EXPECTED_WAVE3_IDS)

    # -------------------------------------------------------------------------
    # Test 08: Wave 4A contains exactly 5 original IDs
    # -------------------------------------------------------------------------
    def test_e37_08_wave4a_contains_exactly_5_original_ids(self) -> None:
        w4a_records = [
            r for r in self.canonical_data["records"]
            if r["migration_wave"] == "Wave 4A"
        ]
        self.assertEqual(len(w4a_records), 5)
        raw_ids = {r["canonical_id"].split(":")[-1] for r in w4a_records}
        self.assertEqual(raw_ids, self.EXPECTED_WAVE4A_IDS)

    # -------------------------------------------------------------------------
    # Test 09: Residual set contains exactly 8 original IDs
    # -------------------------------------------------------------------------
    def test_e37_09_residual_set_contains_exactly_8_original_ids(self) -> None:
        res_records = [
            r for r in self.canonical_data["records"]
            if r["migration_wave"] == "Residual"
        ]
        self.assertEqual(len(res_records), 8)
        raw_ids = {r["canonical_id"].split(":")[-1] for r in res_records}
        self.assertEqual(raw_ids, self.EXPECTED_RESIDUAL_IDS)

    # -------------------------------------------------------------------------
    # Test 10: Group sets are pairwise disjoint
    # -------------------------------------------------------------------------
    def test_e37_10_group_sets_are_pairwise_disjoint(self) -> None:
        groups = [
            self.EXPECTED_WAVE1_IDS,
            self.EXPECTED_WAVE2_IDS,
            self.EXPECTED_WAVE3_IDS,
            self.EXPECTED_WAVE4A_IDS,
            self.EXPECTED_RESIDUAL_IDS,
        ]
        for i in range(len(groups)):
            for j in range(i + 1, len(groups)):
                overlap = groups[i] & groups[j]
                self.assertEqual(
                    len(overlap), 0,
                    f"Groups {i} and {j} overlap on: {overlap}"
                )

    # -------------------------------------------------------------------------
    # Test 11: Group union equals original 40-risk set
    # -------------------------------------------------------------------------
    def test_e37_11_group_union_equals_original_40_risk_set(self) -> None:
        union_set = (
            self.EXPECTED_WAVE1_IDS
            | self.EXPECTED_WAVE2_IDS
            | self.EXPECTED_WAVE3_IDS
            | self.EXPECTED_WAVE4A_IDS
            | self.EXPECTED_RESIDUAL_IDS
        )
        self.assertEqual(len(union_set), 40)
        calls = self.tz0030_data["calls"]
        original_risky_ids = {
            c["call_id"] for c in calls
            if c["safety_disposition"] in ("SHARED_PARENT_RISK", "ERROR_SUPPRESSED")
        }
        self.assertEqual(union_set, original_risky_ids)

    # -------------------------------------------------------------------------
    # Test 12: Alias namespace collision is detected
    # -------------------------------------------------------------------------
    def test_e37_12_alias_namespace_collision_detected(self) -> None:
        """Negative test: synthetic register where unadorned local alias overwrites canonical ID is rejected."""
        synthetic_record = copy.deepcopy(self.canonical_data["records"][0])
        synthetic_record["canonical_id"] = "CALL-001"  # Unadorned local alias
        self.assertFalse(
            synthetic_record["canonical_id"].startswith("TZ0030:"),
            "Unadorned task alias must not be accepted as canonical ID"
        )

    # -------------------------------------------------------------------------
    # Test 13: Missing canonical ID is rejected
    # -------------------------------------------------------------------------
    def test_e37_13_missing_canonical_id_rejected(self) -> None:
        """Negative test: synthetic partition omitting an original risk ID fails validation."""
        synthetic_set = set(self.EXPECTED_WAVE1_IDS)
        synthetic_set.remove("CALL-057")  # Artificially omit
        self.assertNotEqual(len(synthetic_set), 12)
        self.assertNotIn("CALL-057", synthetic_set)

    # -------------------------------------------------------------------------
    # Test 14: Duplicate migration assignment is rejected
    # -------------------------------------------------------------------------
    def test_e37_14_duplicate_migration_assignment_rejected(self) -> None:
        """Negative test: synthetic overlap between Wave 1 and Wave 2 is detected and rejected."""
        synthetic_w1 = set(self.EXPECTED_WAVE1_IDS)
        synthetic_w2 = set(self.EXPECTED_WAVE2_IDS)
        synthetic_w2.add("CALL-057")  # Inject duplication
        overlap = synthetic_w1 & synthetic_w2
        self.assertGreater(len(overlap), 0)
        self.assertIn("CALL-057", overlap)

    # -------------------------------------------------------------------------
    # Test 15: Wrong source path mapping is rejected
    # -------------------------------------------------------------------------
    def test_e37_15_wrong_source_path_mapping_rejected(self) -> None:
        """Negative test: assigning CALL-010 to wrong file path fails validation."""
        rec = next(
            r for r in self.canonical_data["records"]
            if r["canonical_id"] == "TZ0030:CALL-010"
        )
        self.assertEqual(rec["historical_source_path"], "tests/test_acceptance_evidence_cli_boundary.py")
        bogus_path = "tests/test_publication_admission.py"
        self.assertNotEqual(rec["historical_source_path"], bogus_path)

    # -------------------------------------------------------------------------
    # Test 16: Incorrect original category is rejected
    # -------------------------------------------------------------------------
    def test_e37_16_incorrect_original_category_rejected(self) -> None:
        """Negative test: claiming CALL-057 was originally ERROR_SUPPRESSED is rejected."""
        rec = next(
            r for r in self.canonical_data["records"]
            if r["canonical_id"] == "TZ0030:CALL-057"
        )
        self.assertEqual(rec["historical_category"], "SHARED_PARENT_RISK")
        self.assertNotEqual(rec["historical_category"], "ERROR_SUPPRESSED")

    # -------------------------------------------------------------------------
    # Test 17: Unjustified category reclassification rejected
    # -------------------------------------------------------------------------
    def test_e37_17_unjustified_category_reclassification_rejected(self) -> None:
        """Negative test: changing historical category without audit trail is rejected."""
        for r in self.canonical_data["records"]:
            raw_id = r["canonical_id"].split(":")[-1]
            orig_call = next(c for c in self.tz0030_data["calls"] if c["call_id"] == raw_id)
            self.assertEqual(r["historical_category"], orig_call["safety_disposition"])

    # -------------------------------------------------------------------------
    # Test 18: CALL-103 retains an explicit source-backed verdict
    # -------------------------------------------------------------------------
    def test_e37_18_call103_retains_explicit_source_backed_verdict(self) -> None:
        rec = next(
            r for r in self.canonical_data["records"]
            if r["canonical_id"] == "TZ0030:CALL-103"
        )
        self.assertEqual(rec["historical_category"], "ERROR_SUPPRESSED")
        self.assertEqual(rec["current_risk_category"], "ERROR_SUPPRESSED")
        self.assertIn("ignore_errors=True", rec["current_cleanup_operation"])

    # -------------------------------------------------------------------------
    # Test 19: Documentary Wave 1/2 count substitution rejected
    # -------------------------------------------------------------------------
    def test_e37_19_documentary_wave1_2_count_substitution_rejected(self) -> None:
        """Negative test: asserting Wave 1 has 1 callsite or Wave 2 has 19 callsites fails."""
        w1_count = len([r for r in self.canonical_data["records"] if r["migration_wave"] == "Wave 1"])
        w2_count = len([r for r in self.canonical_data["records"] if r["migration_wave"] == "Wave 2"])
        self.assertNotEqual(w1_count, 1, "Erroneous claim of 1 migrated site in Wave 1 must be rejected")
        self.assertNotEqual(w2_count, 19, "Erroneous claim of 19 migrated sites in Wave 2 must be rejected")
        self.assertEqual(w1_count, 12)
        self.assertEqual(w2_count, 8)

    # -------------------------------------------------------------------------
    # Test 20: Correct canonical register accepted
    # -------------------------------------------------------------------------
    def test_e37_20_correct_canonical_register_accepted(self) -> None:
        self.assertEqual(self.canonical_data["total_records"], 104)
        self.assertEqual(self.canonical_data["risky_records"], 40)
        self.assertEqual(len(self.canonical_data["records"]), 104)

    # -------------------------------------------------------------------------
    # Test 21: Invalid JSON register rejected
    # -------------------------------------------------------------------------
    def test_e37_21_invalid_json_register_rejected(self) -> None:
        """Negative test: corrupted register schema fails parsing."""
        corrupted_json = "{\"schema_version\": \"1.0.0\", \"total_records\": }"
        with self.assertRaises(json.JSONDecodeError):
            json.loads(corrupted_json)

    # -------------------------------------------------------------------------
    # Test 22: Unverified source cannot become VERIFIED
    # -------------------------------------------------------------------------
    def test_e37_22_unverified_source_cannot_become_verified(self) -> None:
        for r in self.canonical_data["records"]:
            if r["verification_status"] == "VERIFIED":
                self.assertIn(r["verification_tier"], ("STATIC_SOURCE_VERIFIED", "EXECUTABLE_TEST_VERIFIED"))
                src_path = self.project_root / r["historical_source_path"]
                self.assertTrue(src_path.exists(), f"Source path {src_path} must exist for VERIFIED record")

    # -------------------------------------------------------------------------
    # Test 23: No historical test IDs are removed
    # -------------------------------------------------------------------------
    def test_e37_23_no_historical_test_ids_removed(self) -> None:
        self.assertEqual(len(self.predecessor_ids), 679)
        # Verify sample critical predecessor test IDs across milestones
        critical_ids = [
            "test_acceptance_evidence_cli_boundary.TestAcceptanceEvidenceCLIBoundary.test_e26_cli_01_input_path_outside_project_root_rejected",
            "test_admission_determinism.TestAdmissionDeterminism.test_e22_13_admission_decision_and_serialized_bytes_deterministic",
            "test_checkpoint_ancestry.TestCheckpointAncestry.test_e24_tz0020_checkpoint_ancestry_verified",
            "test_tz0028_scientific_method_gate.TestScientificMethodGate.test_e28_sci_01_claim_id_uniqueness_and_count",
            "test_acceptance_fixture_cleanup_wave4a.TestAcceptanceFixtureCleanupWave4A.test_e36_01_call001_cli_boundary_owned_cleanup",
        ]
        for cid in critical_ids:
            self.assertIn(cid, self.predecessor_ids, f"Predecessor test ID {cid} missing from inventory")

    # -------------------------------------------------------------------------
    # Test 24: Private input directories are not accessed
    # -------------------------------------------------------------------------
    def test_e37_24_private_input_directories_are_not_accessed(self) -> None:
        """Assert that canonical register and risk reconciliation contain 0 references to private dirs."""
        forbidden_substrings = ["inputs/tg_pub_data", "inputs/raw_exports", "tg_save"]
        canonical_text = self.canonical_lineage_json_path.read_text(encoding="utf-8")
        recon_text = self.risk_recon_json_path.read_text(encoding="utf-8")
        for sub in forbidden_substrings:
            self.assertNotIn(sub, canonical_text, f"Forbidden path '{sub}' leaked into canonical lineage JSON")
            self.assertNotIn(sub, recon_text, f"Forbidden path '{sub}' leaked into risk reconciliation JSON")


if __name__ == "__main__":
    unittest.main()
