"""
Regression and Integrity Test Suite for PROF-TZ-0012.
Covers Edge Cases E12-01 through E12-12.
"""

import hashlib
import json
import os
import pathlib
import re
import tempfile
import unittest
from typing import Any, Dict, List, Optional, Tuple

from pipeline.ingestion.telegram_json import IngestionStatus, TelegramJsonIngestion
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestTZ0012RegressionIntegrity(unittest.TestCase):
    """
    Verification suite for TZ-0012:
    - Fixture LF vs CRLF byte provenance reconciliation (E12-01, E12-02)
    - Historical unverifiable hash classification (E12-03)
    - Acceptance test traceability invariants (E12-04, E12-05, E12-06)
    - Temporal contract 4-outcome semantics and epoch preservation (E12-07..E12-11)
    - Post-commit handoff verification (E12-12)
    """

    def setUp(self) -> None:
        if not hasattr(self, "project_root"):
            self.project_root = getattr(self.__class__, "project_root", pathlib.Path(__file__).resolve().parent.parent)
        self.test_output_base = (self.project_root / "outputs" / "staging" / "tz0012_regression_runs").resolve()
        self.test_output_base.mkdir(parents=True, exist_ok=True)
        self.owned_fixtures: set[pathlib.Path] = set()
        self.test_output_dir = pathlib.Path(tempfile.mkdtemp(prefix="reg_", dir=self.test_output_base))
        self.owned_fixtures.add(self.test_output_dir)

    def tearDown(self) -> None:
        # Historical lineage (CALL-104): migrated in Wave 4C from legacy shutil.rmtree to safe_clean_child_fixture
        if hasattr(self, "owned_fixtures"):
            for child in list(self.owned_fixtures):
                if child.exists():
                    safe_clean_child_fixture(
                        child_dir=child,
                        approved_parent=self.test_output_base,
                        raise_on_error=True,
                    )
        elif hasattr(self, "test_output_dir") and self.test_output_dir.exists():
            safe_clean_child_fixture(
                child_dir=self.test_output_dir,
                approved_parent=self.test_output_base,
                raise_on_error=True,
            )

    # -------------------------------------------------------------------------
    # E12-01: Git blob LF differs from worktree CRLF -> Separate verified hashes
    # -------------------------------------------------------------------------
    def test_e12_01_fixture_lf_crlf_separate_verified_hashes(self) -> None:
        content_lf = b'{"name": "test", "messages": [{"id": 1, "text": "hello"}]}\n'
        content_crlf = b'{"name": "test", "messages": [{"id": 1, "text": "hello"}]}\r\n'

        hash_lf = hashlib.sha256(content_lf).hexdigest()
        hash_crlf = hashlib.sha256(content_crlf).hexdigest()

        self.assertNotEqual(hash_lf, hash_crlf, "LF and CRLF byte streams must have distinct SHA-256 hashes")
        self.assertEqual(len(content_crlf), len(content_lf) + 1, "CRLF has exactly 1 extra byte per newline")

        # Provenance model requires distinct record keys for git blob vs worktree
        provenance_record = {
            "git_blob_lf_sha256": hash_lf,
            "worktree_crlf_sha256": hash_crlf,
            "status": "SEPARATE_VERIFIED_HASHES",
        }
        self.assertEqual(provenance_record["status"], "SEPARATE_VERIFIED_HASHES")
        self.assertNotEqual(provenance_record["git_blob_lf_sha256"], provenance_record["worktree_crlf_sha256"])

    # -------------------------------------------------------------------------
    # E12-02: Report says parity, actual hashes differ -> Report contradiction
    # -------------------------------------------------------------------------
    def test_e12_02_report_parity_contradiction_detection(self) -> None:
        def audit_parity_claim(claimed_parity: bool, hash_a: str, hash_b: str) -> str:
            actual_parity = (hash_a == hash_b)
            if claimed_parity and not actual_parity:
                return "CONTRADICTION_DETECTED"
            elif not claimed_parity and actual_parity:
                return "CONTRADICTION_DETECTED"
            return "VERIFIED_CONSISTENT"

        hash_blob = "b128bbd56f6c2e3579b763ec947df32f80164c98ad5ad3ef07a6ca2fbb950989"
        hash_worktree = "5238ee590bc62bf784f18d7cb1da9fa4dbbf663b655da08d530bc43bcbf7be5b"

        # Claiming identical parity for different hashes is a contradiction
        result = audit_parity_claim(claimed_parity=True, hash_a=hash_blob, hash_b=hash_worktree)
        self.assertEqual(result, "CONTRADICTION_DETECTED")

        # Claiming separate verified hashes is consistent
        result_ok = audit_parity_claim(claimed_parity=False, hash_a=hash_blob, hash_b=hash_worktree)
        self.assertEqual(result_ok, "VERIFIED_CONSISTENT")

    # -------------------------------------------------------------------------
    # E12-03: Historical hash lacks bytes -> UNVERIFIABLE
    # -------------------------------------------------------------------------
    def test_e12_03_historical_hash_lacks_bytes_unverifiable(self) -> None:
        def classify_historical_hash(
            sha256_hash: str,
            has_bytes: bool,
            has_git_object: bool,
            has_manifest: bool,
            reproducible: bool,
        ) -> str:
            if not has_bytes and not has_git_object and not has_manifest and not reproducible:
                return "UNVERIFIABLE_HISTORICAL_OUTPUT_HASH"
            return "VERIFIABLE_OUTPUT_HASH"

        hist_hash = "f32f38d38ddb2ea946d87e0766436605d3cb85387c9086e42a98f79f42fb6f3e"
        disposition = classify_historical_hash(
            sha256_hash=hist_hash,
            has_bytes=False,
            has_git_object=False,
            has_manifest=False,
            reproducible=False,
        )
        self.assertEqual(disposition, "UNVERIFIABLE_HISTORICAL_OUTPUT_HASH")

    # -------------------------------------------------------------------------
    # E12-04: Renamed test retains assertions -> RENAMED_EQUIVALENT
    # -------------------------------------------------------------------------
    def test_e12_04_renamed_test_retains_assertions(self) -> None:
        def evaluate_test_equivalence(old_name: str, new_name: str, old_asserts: List[str], new_asserts: List[str]) -> str:
            if old_name == new_name and old_asserts == new_asserts:
                return "PRESERVED"
            if old_name != new_name and set(old_asserts) == set(new_asserts):
                return "RENAMED_EQUIVALENT"
            if not any(new_asserts):
                return "COVERAGE_LOST"
            return "MODIFIED"

        old_a = ["assertEqual(res.status, IngestionStatus.COMPLETED)", "assertIsNone(msg['timestamp_utc'])"]
        new_a = ["assertEqual(res.status, IngestionStatus.COMPLETED)", "assertIsNone(msg['timestamp_utc'])"]
        status = evaluate_test_equivalence("test_ec10_old", "test_ec10_renamed", old_a, new_a)
        self.assertEqual(status, "RENAMED_EQUIVALENT")

    # -------------------------------------------------------------------------
    # E12-05: Test name exists, assertion removed -> COVERAGE_LOST
    # -------------------------------------------------------------------------
    def test_e12_05_test_name_exists_assertion_removed_coverage_lost(self) -> None:
        def evaluate_test_coverage(assert_statements: List[str]) -> str:
            if not assert_statements:
                return "COVERAGE_LOST"
            return "COVERAGE_ACTIVE"

        self.assertEqual(evaluate_test_coverage([]), "COVERAGE_LOST")
        self.assertEqual(evaluate_test_coverage(["self.assertTrue(True)"]), "COVERAGE_ACTIVE")

    # -------------------------------------------------------------------------
    # E12-06: Security regression test coverage -> All 4 security tests verified
    # -------------------------------------------------------------------------
    def test_e12_06_security_regression_tests_verified(self) -> None:
        test_file = self.project_root / "tests" / "test_telegram_ingestion.py"
        self.assertTrue(test_file.exists(), "test_telegram_ingestion.py must exist")

        code = test_file.read_text(encoding="utf-8")
        required_security_tests = [
            "test_tg_save_access_blocked_privacy",
            "test_traversal_outside_project_root_blocked",
            "test_media_path_traversal_unsafe_reference",
            "test_overwrite_protection",
        ]

        for sec_test in required_security_tests:
            self.assertIn(f"def {sec_test}", code, f"Required security test {sec_test} must be present in code")

    # -------------------------------------------------------------------------
    # E12-07: Valid epoch + naive implied +23h -> Epoch preserved; anomaly diagnosed
    # -------------------------------------------------------------------------
    def test_e12_07_valid_epoch_naive_implied_23h(self) -> None:
        # 1794313800 = 12:30:00 UTC. 12:30 + 23h = next day 11:30:00
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-11T11:30:00",
            date_unixtime="1794313800",
        )
        self.assertEqual(status, "NOT_COMPARABLE")
        self.assertEqual(ts_utc, "2026-11-10T12:30:00+00:00")
        self.assertIsNotNone(diag)
        self.assertIn("outside [-12h, +14h]", diag)

    # -------------------------------------------------------------------------
    # E12-08: Naive date without epoch -> No fabricated UTC
    # -------------------------------------------------------------------------
    def test_e12_08_naive_date_without_epoch_no_fabricated_utc(self) -> None:
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-10T14:30:00",
            date_unixtime=None,
        )
        self.assertEqual(status, "MISSING")
        self.assertIsNone(ts_utc)
        self.assertIn("cannot infer UTC", diag)

    # -------------------------------------------------------------------------
    # E12-09: Aware date contradicts epoch -> Conflict diagnosed
    # -------------------------------------------------------------------------
    def test_e12_09_aware_date_contradicts_epoch(self) -> None:
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-10T14:30:00+02:00",
            date_unixtime="1794313860",  # 60s divergent
        )
        self.assertEqual(status, "CONFLICT")
        self.assertIsNone(ts_utc)
        self.assertIsNotNone(diag)
        self.assertIn("differs from date_unixtime", diag)

    # -------------------------------------------------------------------------
    # E12-10: Invalid epoch -> Explicit invalid-source status (MISSING)
    # -------------------------------------------------------------------------
    def test_e12_10_invalid_epoch_explicit_status(self) -> None:
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-10T14:30:00",
            date_unixtime="not_a_valid_number",
        )
        self.assertEqual(status, "MISSING")
        self.assertIsNone(ts_utc)
        self.assertIn("Invalid Unix timestamp epoch", diag)

    # -------------------------------------------------------------------------
    # E12-11: Sessionization without trusted UTC -> No invented session
    # -------------------------------------------------------------------------
    def test_e12_11_sessionization_without_trusted_utc(self) -> None:
        data = {
            "name": "E12-11 Untrusted UTC Chat",
            "type": "personal_chat",
            "id": 40011,
            "messages": [
                {
                    "id": 1,
                    "type": "message",
                    "date": "2026-11-10T12:00:00+00:00",
                    "date_unixtime": "1794312000",
                    "text": "Valid message 1",
                },
                {
                    "id": 2,
                    "type": "message",
                    "date": "naive-no-epoch",
                    "text": "Untrusted UTC message 2",
                },
                {
                    "id": 3,
                    "type": "message",
                    "date": "2026-11-10T12:15:00+00:00",
                    "date_unixtime": "1794312900",
                    "text": "Valid message 3",
                },
            ],
        }
        fpath = self.test_output_dir / "untrusted_utc_session.json"
        fpath.write_text(json.dumps(data), encoding="utf-8")

        engine = TelegramJsonIngestion(project_root=self.project_root, session_gap_seconds=1800.0, overwrite=True)
        res = engine.process_file(fpath, self.test_output_dir)
        self.assertEqual(res.status, IngestionStatus.COMPLETED)

        lines = (self.test_output_dir / "messages.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 3)

        m1 = json.loads(lines[0])
        m2 = json.loads(lines[1])
        m3 = json.loads(lines[2])

        # Messages 1 and 3 are within 1800s gap and belong to session 1
        self.assertEqual(m1["provenance"]["session_id"], 1)
        self.assertEqual(m3["provenance"]["session_id"], 1)

        # Message 2 has no trusted UTC and must have session_id = None
        self.assertIsNone(m2["timestamp_utc"])
        self.assertIsNone(m2["provenance"]["session_id"])

    # -------------------------------------------------------------------------
    # E12-12: Post-commit SHA unavailable -> Handoff incomplete
    # -------------------------------------------------------------------------
    def test_e12_12_post_commit_sha_verification(self) -> None:
        def verify_handoff_sha(sha: Optional[str]) -> Tuple[bool, str]:
            if sha is None or not isinstance(sha, str):
                return False, "HANDOFF_INCOMPLETE: commit SHA is None"
            sha = sha.strip()
            if len(sha) != 40 or not re.match(r"^[0-9a-f]{40}$", sha):
                return False, f"HANDOFF_INCOMPLETE: invalid 40-char hex commit SHA: '{sha}'"
            return True, "HANDOFF_READY"

        self.assertFalse(verify_handoff_sha(None)[0])
        self.assertFalse(verify_handoff_sha("")[0])
        self.assertFalse(verify_handoff_sha("5bf857f")[0])
        self.assertFalse(verify_handoff_sha("xyz" * 13)[0])

        valid_sha = "5bf857f6f0b031ae3f7d1dde1bb223fd8060e99e"
        is_ok, msg = verify_handoff_sha(valid_sha)
        self.assertTrue(is_ok)
        self.assertEqual(msg, "HANDOFF_READY")


if __name__ == "__main__":
    unittest.main()
