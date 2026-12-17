"""
Unit & Integration Test Suite for TZ-0011 Temporal Provenance Contract.
Covers Edge Cases E11-01 through E11-12, validating:
- Plausible timezone offset != Verified timezone
- Authoritative UTC derivation from date_unixtime
- No fabricated UTC or sessions for naive/conflicting timestamps
- Deterministic sessionization under temporal uncertainty
"""

import datetime
import json
import pathlib
import shutil
import tempfile
import unittest

from pipeline.ingestion.telegram_json import (
    IngestionStatus,
    TelegramJsonIngestion,
)
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestTZ0011TemporalProvenance(unittest.TestCase):
    """Granular verification of TZ-0011 temporal provenance contract."""

    def setUp(self) -> None:
        if not hasattr(self, "project_root"):
            self.project_root = getattr(self.__class__, "project_root", pathlib.Path(__file__).resolve().parent.parent)
        self.test_output_base = (self.project_root / "outputs" / "staging" / "tz0011_temporal_runs").resolve()
        self.test_output_base.mkdir(parents=True, exist_ok=True)
        self.owned_fixtures: set[pathlib.Path] = set()
        self.temp_dir = tempfile.mkdtemp(prefix="temporal_", dir=self.test_output_base)
        self.test_output_dir = pathlib.Path(self.temp_dir)
        self.owned_fixtures.add(self.test_output_dir)

    def tearDown(self) -> None:
        # Historical lineage (CALL-103): migrated in Wave 4C from legacy shutil.rmtree to safe_clean_child_fixture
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
        elif hasattr(self, "temp_dir") and pathlib.Path(self.temp_dir).exists():
            safe_clean_child_fixture(
                child_dir=pathlib.Path(self.temp_dir),
                approved_parent=self.test_output_base,
                raise_on_error=True,
            )

    # -------------------------------------------------------------------------
    # E11-01: Timezone-aware date + agreeing epoch -> CONSISTENT
    # -------------------------------------------------------------------------
    def test_e11_01_aware_date_agreeing_epoch_consistent(self) -> None:
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-10T14:30:00+02:00",
            date_unixtime="1794313800",  # Exact 12:30:00 UTC
        )
        self.assertEqual(status, "CONSISTENT")
        self.assertEqual(ts_utc, "2026-11-10T12:30:00+00:00")
        self.assertIn("agree within", diag)

    # -------------------------------------------------------------------------
    # E11-02: Timezone-aware date + epoch differs by 60s -> CONFLICT
    # -------------------------------------------------------------------------
    def test_e11_02_aware_date_divergent_epoch_conflict(self) -> None:
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-10T14:30:00+02:00",
            date_unixtime="1794313860",  # 12:31:00 UTC (60s drift)
        )
        self.assertEqual(status, "CONFLICT")
        self.assertIsNone(ts_utc)
        self.assertIn("differs from date_unixtime", diag)
        self.assertIn("60.0s", diag)

    # -------------------------------------------------------------------------
    # E11-03: Naive date + epoch, implied +02:00 -> NOT_COMPARABLE
    # -------------------------------------------------------------------------
    def test_e11_03_naive_date_standard_offset_not_comparable(self) -> None:
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-10T14:30:00",
            date_unixtime="1794313800",
        )
        # Plausible offset != Verified timezone
        self.assertEqual(status, "NOT_COMPARABLE")
        self.assertEqual(ts_utc, "2026-11-10T12:30:00+00:00")
        self.assertIsNone(diag)

    # -------------------------------------------------------------------------
    # E11-04: Naive date + epoch, implied +05:45 (Nepal) -> NOT_COMPARABLE
    # -------------------------------------------------------------------------
    def test_e11_04_naive_date_nepal_offset_not_comparable(self) -> None:
        # 1794313800 = 12:30:00 UTC. 12:30 + 5h45m = 18:15:00
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-10T18:15:00",
            date_unixtime="1794313800",
        )
        self.assertEqual(status, "NOT_COMPARABLE")
        self.assertEqual(ts_utc, "2026-11-10T12:30:00+00:00")
        self.assertIsNone(diag)

    # -------------------------------------------------------------------------
    # E11-05: Naive date + epoch, implied +01:59 (Non-grid) -> NOT_COMPARABLE
    # -------------------------------------------------------------------------
    def test_e11_05_naive_date_nongrid_offset_not_comparable(self) -> None:
        # 1794313800 = 12:30:00 UTC. 12:30 + 1h59m = 14:29:00
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-10T14:29:00",
            date_unixtime="1794313800",
        )
        self.assertEqual(status, "NOT_COMPARABLE")
        self.assertEqual(ts_utc, "2026-11-10T12:30:00+00:00")

    # -------------------------------------------------------------------------
    # E11-06: Naive date + epoch, implied +23:00 -> NOT_COMPARABLE (impossible offset, epoch preserved)
    # -------------------------------------------------------------------------
    def test_e11_06_naive_date_impossible_offset_diagnostic(self) -> None:
        # 1794313800 = 12:30:00 UTC. 12:30 + 23h = next day 11:30:00
        # Per F12-03: status is NOT_COMPARABLE (1 of 4 canonical states), epoch is preserved
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-11T11:30:00",
            date_unixtime="1794313800",
        )
        self.assertEqual(status, "NOT_COMPARABLE")
        self.assertEqual(ts_utc, "2026-11-10T12:30:00+00:00")
        self.assertIsNotNone(diag)
        self.assertIn("outside [-12h, +14h]", diag)

    # -------------------------------------------------------------------------
    # E11-07: Naive date without epoch -> MISSING, No fabricated UTC
    # -------------------------------------------------------------------------
    def test_e11_07_naive_date_without_epoch_no_fabricated_utc(self) -> None:
        # Per F12-03: absence of epoch is classified as MISSING
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-10T14:30:00",
            date_unixtime=None,
        )
        self.assertEqual(status, "MISSING")
        self.assertIsNone(ts_utc)
        self.assertIn("cannot infer UTC", diag)

    # -------------------------------------------------------------------------
    # E11-08: Epoch without date -> UTC from epoch, no cross-check claim
    # -------------------------------------------------------------------------
    def test_e11_08_epoch_without_date_utc_from_epoch(self) -> None:
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw=None,
            date_unixtime="1794313800",
        )
        self.assertEqual(status, "MISSING")
        self.assertEqual(ts_utc, "2026-11-10T12:30:00+00:00")
        self.assertIn("UTC derived solely from date_unixtime", diag)

    # -------------------------------------------------------------------------
    # E11-09: DST-ambiguous naive date -> NOT_COMPARABLE
    # -------------------------------------------------------------------------
    def test_e11_09_dst_ambiguous_naive_date_not_comparable(self) -> None:
        # Fall-back transition hour (e.g. 02:30 occurs twice in DST transitions)
        status, ts_utc, _ = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-10-25T02:30:00",
            date_unixtime="1792888200",
        )
        self.assertEqual(status, "NOT_COMPARABLE")
        self.assertIsNotNone(ts_utc)

    # -------------------------------------------------------------------------
    # E11-10: Invalid epoch -> MISSING validation failure (F12-03 4 canonical states)
    # -------------------------------------------------------------------------
    def test_e11_10_invalid_epoch_fails(self) -> None:
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw="2026-11-10T14:30:00",
            date_unixtime="invalid_timestamp_text",
        )
        self.assertEqual(status, "MISSING")
        self.assertIsNone(ts_utc)
        self.assertIn("Invalid Unix timestamp epoch", diag)

    # -------------------------------------------------------------------------
    # E11-11: Both timestamps missing -> MISSING
    # -------------------------------------------------------------------------
    def test_e11_11_both_timestamps_missing(self) -> None:
        status, ts_utc, diag = TelegramJsonIngestion.evaluate_timestamp_comparability(
            timestamp_raw=None,
            date_unixtime=None,
        )
        self.assertEqual(status, "MISSING")
        self.assertIsNone(ts_utc)

    # -------------------------------------------------------------------------
    # E11-12: Sessionization with unknown UTC -> No invented session
    # -------------------------------------------------------------------------
    def test_e11_12_sessionization_with_unknown_utc_no_invented_session(self) -> None:
        data = {
            "name": "E11-12 Unknown UTC Chat",
            "type": "personal_chat",
            "id": 30012,
            "messages": [
                {
                    "id": 1,
                    "type": "message",
                    "date": "2026-11-10T12:00:00+00:00",
                    "date_unixtime": "1794312000",
                    "text": "Valid message"
                },
                {
                    "id": 2,
                    "type": "message",
                    "date": "naive-without-epoch",  # No valid UTC
                    "text": "Message with unknown UTC"
                }
            ]
        }
        fpath = self.test_output_dir / "unknown_utc_chat.json"
        fpath.write_text(json.dumps(data), encoding="utf-8")

        engine = TelegramJsonIngestion(project_root=self.project_root, session_gap_seconds=1800.0, overwrite=True)
        res = engine.process_file(fpath, self.test_output_dir)
        self.assertEqual(res.status, IngestionStatus.COMPLETED)

        lines = (self.test_output_dir / "messages.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)

        m1 = json.loads(lines[0])
        m2 = json.loads(lines[1])

        self.assertEqual(m1["provenance"]["session_id"], 1)
        self.assertIsNone(m2["timestamp_utc"])
        self.assertIsNone(m2["provenance"]["session_id"])


if __name__ == "__main__":
    unittest.main()
