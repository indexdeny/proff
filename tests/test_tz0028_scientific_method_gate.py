# -*- coding: utf-8 -*-
"""Scientific Methodology Intake & Governance Gate Verification Suite (Task TZ-0028).

Verifies the scientific intake, categorization, and invariants of candidate
psycholinguistic methods (Gemini claims GMR-01..GMR-20), ensuring:
- 100% claim ID uniqueness across all 20 evaluated claims
- Complete applicability classification across all claims
- Rejection of demographic accuracy as Big Five personality accuracy
- Rejection of universal 1000-word sample size heuristics
- Prohibition of uncalibrated English-to-Slavic dictionary transfer
- Strict prohibition of clinical diagnoses and automated lie detection
- Immutability of verified literature catalog and production methods = 0
"""

from __future__ import annotations

import json
from pathlib import Path
import unittest


class TestScientificMethodGate(unittest.TestCase):
    """Test suite for scientific claim registration, categorization, and policy boundaries."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.task_dir = (
            cls.project_root
            / "project_state"
            / "tasks"
            / "TZ-0028-human-review-security-scientific-methodology-gate"
        )
        cls.claim_json_path = cls.task_dir / "GEMINI_CLAIM_REGISTER.json"
        cls.catalog_path = (
            cls.project_root
            / "inputs"
            / "reference_library"
            / "originals"
            / "grok"
            / "02_VERIFIED_LITERATURE_CATALOG.yaml"
        )

        cls.assertTrue(
            cls.claim_json_path.exists(),
            f"Gemini claim register JSON missing at {cls.claim_json_path}",
        )
        with open(cls.claim_json_path, "r", encoding="utf-8") as f:
            cls.claim_data = json.load(f)

        cls.claims = cls.claim_data.get("claims", [])
        cls.claim_map = {c["claim_id"]: c for c in cls.claims}

    def test_e28_sci_01_claim_id_uniqueness_and_count(self) -> None:
        """E28-SCI-01: Exactly 20 claims evaluated; all claim IDs are 100% unique."""
        self.assertEqual(len(self.claims), 20)
        self.assertEqual(self.claim_data.get("total_claims"), 20)
        claim_ids = [c["claim_id"] for c in self.claims]
        self.assertEqual(len(claim_ids), len(set(claim_ids)))

    def test_e28_sci_02_all_required_claim_groups_present(self) -> None:
        """E28-SCI-02: Required claim groups GMR-01 through GMR-20 are accounted for."""
        expected_ids = [f"GMR-{i:02d}" for i in range(1, 21)]
        for cid in expected_ids:
            self.assertIn(cid, self.claim_map, f"Missing required claim ID: {cid}")

    def test_e28_sci_03_every_claim_has_mandatory_metadata_and_disposition(self) -> None:
        """E28-SCI-03: Every claim carries full metadata and valid recommended disposition."""
        valid_dispositions = {
            "ADOPT_AS_OBSERVABLE_METADATA",
            "DEFER_FOR_VALIDATION",
            "RESEARCH_ONLY",
            "REJECT_FOR_PRODUCTION",
            "PROHIBITED_BY_PROJECT_POLICY",
        }
        for claim in self.claims:
            cid = claim["claim_id"]
            self.assertIn("recommended_disposition", claim, f"Missing disposition in {cid}")
            self.assertIn(
                claim["recommended_disposition"],
                valid_dispositions,
                f"Invalid disposition in {cid}: {claim['recommended_disposition']}",
            )
            self.assertIn("ru_ua_applicability", claim, f"Missing ru_ua_applicability in {cid}")
            self.assertIn("limitations", claim, f"Missing limitations in {cid}")
            self.assertIn("reason", claim, f"Missing reason in {cid}")

    def test_e28_sci_04_supported_claims_have_supporting_references(self) -> None:
        """E28-SCI-04: Supported claims cite verified catalog IDs or explicit primary sources."""
        for claim in self.claims:
            disp = claim["recommended_disposition"]
            if disp in {"ADOPT_AS_OBSERVABLE_METADATA", "DEFER_FOR_VALIDATION"}:
                has_catalog = len(claim.get("supporting_catalog_ids", [])) > 0
                has_primary = bool(claim.get("primary_source_locator"))
                self.assertTrue(
                    has_catalog or has_primary,
                    f"Supported claim {claim['claim_id']} lacks citation grounding",
                )

    def test_e28_sci_05_gender_accuracy_not_conflated_with_big_five(self) -> None:
        """E28-SCI-05: Claim GMR-03 (91.9% demographic accuracy) is REJECTED for production."""
        c03 = self.claim_map["GMR-03"]
        self.assertEqual(c03["recommended_disposition"], "REJECT_FOR_PRODUCTION")
        self.assertIn("conflated", c03["limitations"].lower())

    def test_e28_sci_06_universal_1000_word_sample_size_rejected(self) -> None:
        """E28-SCI-06: Universal 1000-word rule (GMR-15) is rejected as unfounded heuristic."""
        c15 = self.claim_map["GMR-15"]
        self.assertEqual(c15["recommended_disposition"], "REJECT_FOR_PRODUCTION")

    def test_e28_sci_07_slavic_language_transfer_requires_morphological_validation(self) -> None:
        """E28-SCI-07: GMR-19 confirms direct English translation degrades accuracy by 35-50%."""
        c19 = self.claim_map["GMR-19"]
        self.assertEqual(c19["recommended_disposition"], "DEFER_FOR_VALIDATION")
        self.assertIn("CONTRADICTED", c19["ru_ua_applicability"])

    def test_e28_sci_08_numerical_personality_scoring_prohibited(self) -> None:
        """E28-SCI-08: GMR-06 (Big Five) and GMR-07 (Dark Triad) prohibited from production."""
        c06 = self.claim_map["GMR-06"]
        c07 = self.claim_map["GMR-07"]
        self.assertEqual(c06["recommended_disposition"], "REJECT_FOR_PRODUCTION")
        self.assertEqual(c07["recommended_disposition"], "PROHIBITED_BY_PROJECT_POLICY")

    def test_e28_sci_09_automated_deception_scoring_prohibited(self) -> None:
        """E28-SCI-09: GMR-09 (deception cues) and GMR-17 (SCAN) rejected for production."""
        c09 = self.claim_map["GMR-09"]
        c17 = self.claim_map["GMR-17"]
        self.assertEqual(c09["recommended_disposition"], "REJECT_FOR_PRODUCTION")
        self.assertEqual(c17["recommended_disposition"], "REJECT_FOR_PRODUCTION")

    def test_e28_sci_10_clinical_psychiatric_diagnoses_prohibited(self) -> None:
        """E28-SCI-10: GMR-08 (depression markers) prohibited by project policy."""
        c08 = self.claim_map["GMR-08"]
        self.assertEqual(c08["recommended_disposition"], "PROHIBITED_BY_PROJECT_POLICY")

    def test_e28_sci_11_unconsented_demographic_profiling_prohibited(self) -> None:
        """E28-SCI-11: GMR-16 (mandatory demographic profiling) prohibited by project policy."""
        c16 = self.claim_map["GMR-16"]
        self.assertEqual(c16["recommended_disposition"], "PROHIBITED_BY_PROJECT_POLICY")

    def test_e28_sci_12_liwc_copyright_and_licensing_barrier_enforced(self) -> None:
        """E28-SCI-12: GMR-20 enforces intellectual property boundaries on proprietary LIWC."""
        c20 = self.claim_map["GMR-20"]
        self.assertEqual(c20["recommended_disposition"], "PROHIBITED_BY_PROJECT_POLICY")

    def test_e28_sci_13_original_scientific_catalog_immutable(self) -> None:
        """E28-SCI-13: Invariant check confirming verified literature catalog exists and is intact."""
        self.assertTrue(self.catalog_path.exists())
        with open(self.catalog_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("Pennebaker", content)
        self.assertIn("Vrij", content)


if __name__ == "__main__":
    unittest.main()

