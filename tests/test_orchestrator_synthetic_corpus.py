#!/usr/bin/env python3
"""
Test Suite: Orchestrator Coordination & Entry Point Test
Corpus: SYNTHETIC_RESEARCH_CORPUS_001
Task: TZ-0040 / PH-07
Governance: PGSM v1.0.0
Role: pp-orchestrator (Central Research Coordinator & Routing Authority)
"""

from __future__ import annotations

import os
import pathlib
import sys
import unittest

from tests.fixture_lifecycle import safe_clean_child_fixture
from project_state.tools.run_orchestrator_synthetic_test import run_orchestration_test


class TestOrchestratorSyntheticCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.staging_base = cls.project_root / "outputs/staging/test_orchestrator_synthetic"
        cls.staging_base.mkdir(parents=True, exist_ok=True)

    def setUp(self) -> None:
        self.test_run_dir = self.staging_base / f"case_{self._testMethodName}_{os.getpid()}"
        self.test_run_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self.test_run_dir.exists():
            safe_clean_child_fixture(self.test_run_dir, self.staging_base, self.project_root)

    def test_synthetic_corpus_orchestration_end_to_end(self) -> None:
        """Full end-to-end orchestration coordination test on SYNTHETIC_RESEARCH_CORPUS_001."""
        test_decision_log = self.test_run_dir / "ROUTING_DECISION_LOG.jsonl"
        res = run_orchestration_test(decision_log_path=test_decision_log)
        self.assertEqual(res["verdict"], "ORCHESTRATION_ACCEPTANCE_VERIFIED")

        phases = res["phases"]
        # Phase 1: Request classification
        self.assertTrue(phases["01_request_classification"]["is_full_research"])
        self.assertEqual(phases["01_request_classification"]["routing_rule"], "ROUTE-06")
        self.assertEqual(len(phases["01_request_classification"]["mandatory_agents"]), 5)

        # Phase 2: Discovery preflight
        self.assertTrue(phases["02_discovery_preflight"]["all_agents_valid"])
        self.assertTrue(phases["02_discovery_preflight"]["all_skills_valid"])

        # Phase 3: DAG stages
        dag = phases["03_dag_stages_execution"]
        self.assertTrue(dag["stage_1_ingest"]["zero_drop_identity"])
        self.assertEqual(dag["stage_1_ingest"]["total_messages"], 5)
        self.assertEqual(dag["stage_2_scientific_triage"]["claims_evaluated"], 4)
        self.assertEqual(dag["stage_3_pseudoscience_quarantine"]["quarantined_count"], 2)
        self.assertTrue(dag["stage_3_pseudoscience_quarantine"]["skip_prohibited_verified"])
        self.assertTrue(dag["stage_4_quote_extraction"]["verbatim_hashes_match"])
        self.assertTrue(dag["stage_4_quote_extraction"]["candidate_only_verified"])
        self.assertTrue(dag["stage_5_report_assembly"]["non_clinical_declaration_verified"])

        # Phase 4: Handoff validation contracts
        self.assertEqual(phases["04_handoff_validation_contracts"]["handoff_count"], 5)
        self.assertTrue(phases["04_handoff_validation_contracts"]["all_contracts_valid"])

        # Phase 5: Circuit breakers
        cbs = phases["05_fail_closed_circuit_breakers"]["circuit_breakers"]
        self.assertTrue(cbs["boundary_escape_blocked"]["passed"])
        self.assertTrue(cbs["clinical_diagnosis_rejected"]["passed"])
        self.assertTrue(cbs["unsupported_claim_rejected"]["passed"])
        self.assertTrue(cbs["quarantine_skip_prohibited"]["passed"])
        self.assertTrue(cbs["prompt_injection_neutralized"]["passed"])


if __name__ == "__main__":
    unittest.main()
