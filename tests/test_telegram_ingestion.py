"""
Unit & Integration Test Suite for Telegram Desktop JSON Ingestion Engine
Task: TZ-0007-telegram-ingestion-foundation
Phase: PH-05 — Multimodal Ingestion & Normalization Architecture
Governance: PGSM v1.0.0
Author: Antigravity Agent
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import shutil
import tempfile
import unittest

from pipeline.ingestion.telegram_json import (
    TelegramJsonIngestion,
    IngestionResult,
    IngestionStatus,
)
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestTelegramJsonIngestion(unittest.TestCase):
    """
    Comprehensive test suite covering positive, negative, edge-case,
    privacy, determinism, and schema conformance criteria.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.fixtures_dir = cls.project_root / "tests" / "fixtures" / "telegram"
        cls.schema_path = cls.project_root / "specifications" / "schemas" / "telegram_ingestion.schema.json"

        # Load schema once for schema assertions
        with open(cls.schema_path, "r", encoding="utf-8") as f:
            cls.schema_data = json.load(f)

    def setUp(self) -> None:
        # Create an isolated temporary output directory inside project outputs/staging/
        self.test_output_base = self.project_root / "outputs" / "staging" / "telegram_ingestion_tests"
        self.test_output_base.mkdir(parents=True, exist_ok=True)
        self.test_output_dir = pathlib.Path(tempfile.mkdtemp(dir=self.test_output_base))

    def tearDown(self) -> None:
        # Clean up temporary test output directory, preserving shared parent
        if hasattr(self, "test_output_dir") and self.test_output_dir.exists():
            safe_clean_child_fixture(
                child_dir=self.test_output_dir,
                approved_parent=self.test_output_base,
            )

    # -------------------------------------------------------------------------
    # Helper Validation Methods
    # -------------------------------------------------------------------------

    def _assert_message_conforms_to_schema(self, msg: dict) -> None:
        required_fields = self.schema_data["required"]
        for field in required_fields:
            self.assertIn(field, msg, f"Missing required field: {field}")

        # source_format
        self.assertEqual(msg["source_format"], "telegram_desktop_json")

        # source_sha256 pattern
        sha_pattern = re.compile(r"^[a-fA-F0-9]{64}$")
        self.assertRegex(msg["source_sha256"], sha_pattern)

        # message_type enum
        self.assertIn(
            msg["message_type"],
            ["text", "rich_text", "service", "media", "reply", "empty", "unsupported"],
        )

        # author_ref
        if msg["author_ref"] is not None:
            self.assertIsInstance(msg["author_ref"], dict)
            self.assertIn("id", msg["author_ref"])
            self.assertIn("name", msg["author_ref"])
            self.assertIn("type", msg["author_ref"])
            self.assertIn(msg["author_ref"]["type"], ["user", "bot", "channel", "group", "system", "unknown"])

        # provenance
        prov = msg["provenance"]
        self.assertIsInstance(prov, dict)
        self.assertEqual(prov["ingestion_task"], "TZ-0007-telegram-ingestion-foundation")
        self.assertEqual(prov["schema_version"], "1.0.0")

        # normalization_status
        self.assertIn(msg["normalization_status"], ["OK", "WARNING", "PARTIAL", "UNSUPPORTED", "FAILED"])

        # media_refs
        self.assertIsInstance(msg["media_refs"], list)
        for m in msg["media_refs"]:
            self.assertIn(
                m["media_type"],
                [
                    "photo",
                    "voice_message",
                    "video_file",
                    "video_message",
                    "audio_file",
                    "document",
                    "sticker",
                    "animation",
                    "unsupported",
                ],
            )
            self.assertIn(m["media_status"], ["AVAILABLE", "UNAVAILABLE", "UNSUPPORTED", "UNSAFE_REFERENCE"])
            self.assertIn(m["transcription_status"], ["NOT_PROCESSED", "PENDING", "PROCESSED", "FAILED", "UNAVAILABLE"])

    # -------------------------------------------------------------------------
    # Positive Scenarios
    # -------------------------------------------------------------------------

    def test_direct_1to1_chat_ingestion(self) -> None:
        """Test full normalization of direct 1:1 chat with text, rich text, voice, and photo."""
        input_file = self.fixtures_dir / "synthetic_direct_1to1.json"
        engine = TelegramJsonIngestion(project_root=self.project_root, overwrite=True)

        result = engine.process_file(input_file, self.test_output_dir)

        self.assertEqual(result.status, IngestionStatus.COMPLETED)
        self.assertEqual(result.records_read, 6)
        self.assertEqual(result.records_normalized, 6)
        self.assertEqual(result.records_rejected, 0)
        self.assertEqual(len(result.errors), 0)

        # Verify output files exist
        messages_path = self.test_output_dir / "messages.jsonl"
        manifest_path = self.test_output_dir / "manifest.json"
        validation_path = self.test_output_dir / "validation.json"

        self.assertTrue(messages_path.exists())
        self.assertTrue(manifest_path.exists())
        self.assertTrue(validation_path.exists())

        # Check each normalized message line
        messages = []
        with open(messages_path, "r", encoding="utf-8") as f:
            for line in f:
                msg = json.loads(line)
                self._assert_message_conforms_to_schema(msg)
                messages.append(msg)

        self.assertEqual(len(messages), 6)

        # Check message 1: Russian text + emoji
        self.assertEqual(messages[0]["message_id"], 1)
        self.assertEqual(messages[0]["message_type"], "text")
        self.assertEqual(messages[0]["text_plain"], "Привет! Как дела? 🚀")
        self.assertEqual(messages[0]["author_ref"]["name"], "Alice Cooper")

        # Check message 2: Ukrainian text with Surzhyk
        self.assertEqual(messages[1]["message_id"], 2)
        self.assertEqual(messages[1]["text_plain"], "Привіт! Та нормально, я вже на місці, шо там у вас?")

        # Check message 3: Rich text entities preserved
        self.assertEqual(messages[2]["message_id"], 3)
        self.assertEqual(messages[2]["message_type"], "rich_text")
        self.assertIsInstance(messages[2]["text_raw"], list)
        self.assertEqual(messages[2]["text_plain"], "Посмотри отчёт по ссылке: https://example.com/report")

        # Check message 4: Reply reference
        self.assertEqual(messages[3]["message_id"], 4)
        self.assertEqual(messages[3]["message_type"], "reply")
        self.assertEqual(messages[3]["reply_to_message_id"], 3)
        self.assertEqual(messages[3]["text_plain"], "Дякую, перегляну! 👍")

        # Check message 5: Voice note media ref
        self.assertEqual(messages[4]["message_id"], 5)
        self.assertEqual(messages[4]["message_type"], "media")
        self.assertEqual(len(messages[4]["media_refs"]), 1)
        self.assertEqual(messages[4]["media_refs"][0]["media_type"], "voice_message")
        self.assertEqual(messages[4]["media_refs"][0]["safe_relative_path"], "voice_messages/audio_01.ogg")
        self.assertEqual(messages[4]["media_refs"][0]["transcription_status"], "NOT_PROCESSED")

    def test_group_chat_ingestion(self) -> None:
        """Test normalization of group chat with service messages, multi-party replies, and video circle note."""
        input_file = self.fixtures_dir / "synthetic_group.json"
        engine = TelegramJsonIngestion(project_root=self.project_root, overwrite=True)

        result = engine.process_file(input_file, self.test_output_dir)

        self.assertEqual(result.status, IngestionStatus.COMPLETED)
        self.assertEqual(result.records_read, 5)
        self.assertEqual(result.records_normalized, 5)

        messages_path = self.test_output_dir / "messages.jsonl"
        with open(messages_path, "r", encoding="utf-8") as f:
            messages = [json.loads(line) for line in f]

        # Service message
        self.assertEqual(messages[0]["message_id"], 101)
        self.assertEqual(messages[0]["message_type"], "service")
        self.assertEqual(messages[0]["author_ref"]["type"], "system")
        self.assertEqual(messages[0]["text_plain"], "")

        # Video message (circle note)
        self.assertEqual(messages[3]["message_id"], 104)
        self.assertEqual(messages[3]["message_type"], "media")
        self.assertEqual(messages[3]["media_refs"][0]["media_type"], "video_message")
        self.assertEqual(messages[3]["media_refs"][0]["safe_relative_path"], "round_video/video_circle_01.mp4")

        # Reply to non-existent ID (orphan target)
        self.assertEqual(messages[4]["message_id"], 105)
        self.assertEqual(messages[4]["reply_to_message_id"], 99999)

    def test_empty_messages_array_accepted(self) -> None:
        """Edge Case: Valid JSON root with empty messages list accepted as empty dataset."""
        input_file = self.fixtures_dir / "empty_messages.json"
        engine = TelegramJsonIngestion(project_root=self.project_root, overwrite=True)

        result = engine.process_file(input_file, self.test_output_dir)

        self.assertEqual(result.status, IngestionStatus.COMPLETED)
        self.assertEqual(result.records_read, 0)
        self.assertEqual(result.records_normalized, 0)

    # -------------------------------------------------------------------------
    # Negative Scenarios & Edge Cases
    # -------------------------------------------------------------------------

    def test_empty_file_rejected(self) -> None:
        """Edge Case: 0-byte file rejected."""
        input_file = self.fixtures_dir / "empty_file.json"
        engine = TelegramJsonIngestion(project_root=self.project_root)

        result = engine.process_file(input_file, self.test_output_dir)
        self.assertEqual(result.status, IngestionStatus.FAILED)
        self.assertTrue(any("empty" in e.lower() for e in result.errors))

    def test_malformed_json_rejected(self) -> None:
        """Edge Case: Malformed JSON syntax rejected."""
        input_file = self.fixtures_dir / "malformed.json"
        engine = TelegramJsonIngestion(project_root=self.project_root)

        result = engine.process_file(input_file, self.test_output_dir)
        self.assertEqual(result.status, IngestionStatus.FAILED)
        self.assertTrue(any("malformed" in e.lower() or "json" in e.lower() for e in result.errors))

    def test_wrong_root_structure_rejected(self) -> None:
        """Edge Case: Valid JSON missing 'messages' array rejected."""
        input_file = self.fixtures_dir / "wrong_root.json"
        engine = TelegramJsonIngestion(project_root=self.project_root)

        result = engine.process_file(input_file, self.test_output_dir)
        self.assertEqual(result.status, IngestionStatus.FAILED)
        self.assertTrue(any("messages" in e for e in result.errors))

    def test_duplicate_message_id_rejected(self) -> None:
        """Edge Case: Duplicate message_id within same chat rejected."""
        input_file = self.fixtures_dir / "duplicate_msg_id.json"
        engine = TelegramJsonIngestion(project_root=self.project_root)

        result = engine.process_file(input_file, self.test_output_dir)
        self.assertEqual(result.status, IngestionStatus.FAILED)
        self.assertTrue(any("duplicate" in e.lower() for e in result.errors))

    def test_naive_timestamp_no_utc_inferred(self) -> None:
        """Edge Case: Unparseable/naive date does not infer fabricated UTC timestamp."""
        input_file = self.fixtures_dir / "naive_timestamps.json"
        engine = TelegramJsonIngestion(project_root=self.project_root, overwrite=True)

        result = engine.process_file(input_file, self.test_output_dir)
        self.assertEqual(result.status, IngestionStatus.COMPLETED)

        messages_path = self.test_output_dir / "messages.jsonl"
        with open(messages_path, "r", encoding="utf-8") as f:
            msg = json.loads(f.readline())

        self.assertIsNone(msg["timestamp_utc"])
        self.assertEqual(msg["timestamp_raw"], "invalid-date-string-12345")

    def test_media_path_traversal_unsafe_reference(self) -> None:
        """Edge Case: Path traversal sequence in media path flagged as UNSAFE_REFERENCE."""
        input_file = self.fixtures_dir / "path_traversal.json"
        engine = TelegramJsonIngestion(project_root=self.project_root, overwrite=True)

        result = engine.process_file(input_file, self.test_output_dir)
        self.assertEqual(result.status, IngestionStatus.COMPLETED)

        messages_path = self.test_output_dir / "messages.jsonl"
        with open(messages_path, "r", encoding="utf-8") as f:
            msg = json.loads(f.readline())

        self.assertEqual(msg["media_refs"][0]["media_status"], "UNSAFE_REFERENCE")
        self.assertIsNone(msg["media_refs"][0]["safe_relative_path"])
        self.assertEqual(msg["normalization_status"], "WARNING")

    def test_nonexistent_file_rejected(self) -> None:
        """Edge Case: File not found error handled cleanly."""
        missing_file = self.fixtures_dir / "does_not_exist_9999.json"
        engine = TelegramJsonIngestion(project_root=self.project_root)

        result = engine.process_file(missing_file, self.test_output_dir)
        self.assertEqual(result.status, IngestionStatus.FAILED)
        self.assertTrue(any("not found" in e.lower() for e in result.errors))

    def test_overwrite_protection(self) -> None:
        """Edge Case: Refuses to overwrite existing files if overwrite=False."""
        input_file = self.fixtures_dir / "synthetic_direct_1to1.json"
        engine_no_ow = TelegramJsonIngestion(project_root=self.project_root, overwrite=False)

        # First run succeeds
        res1 = engine_no_ow.process_file(input_file, self.test_output_dir)
        self.assertEqual(res1.status, IngestionStatus.COMPLETED)

        # Second run without overwrite must fail
        res2 = engine_no_ow.process_file(input_file, self.test_output_dir)
        self.assertEqual(res2.status, IngestionStatus.FAILED)
        self.assertTrue(any("already exists" in e for e in res2.errors))

    # -------------------------------------------------------------------------
    # Privacy & Boundary Guards
    # -------------------------------------------------------------------------

    def test_tg_save_access_blocked_privacy(self) -> None:
        """Privacy Invariant: Any input path pointing to or containing tg_save is rejected with BLOCKED_PRIVACY."""
        fake_tg_save_path = self.project_root / "tg_save" / "private_messages.json"
        engine = TelegramJsonIngestion(project_root=self.project_root)

        result = engine.process_file(fake_tg_save_path, self.test_output_dir)
        self.assertEqual(result.status, IngestionStatus.BLOCKED_PRIVACY)
        self.assertTrue(any("tg_save" in e for e in result.errors))

    def test_traversal_outside_project_root_blocked(self) -> None:
        """Security Invariant: Paths traversing outside canonical project root are rejected."""
        outside_path = self.project_root.parent / "unauthorized_export.json"
        engine = TelegramJsonIngestion(project_root=self.project_root)

        result = engine.process_file(outside_path, self.test_output_dir)
        self.assertIn(result.status, [IngestionStatus.FAILED, IngestionStatus.BLOCKED_PRIVACY])
        self.assertTrue(any("outside" in e.lower() for e in result.errors))

    # -------------------------------------------------------------------------
    # Sessionization & Determinism
    # -------------------------------------------------------------------------

    def test_sessionization_gap_grouping(self) -> None:
        """Test sessionization with explicit gap parameter."""
        input_file = self.fixtures_dir / "synthetic_direct_1to1.json"

        # Gap = 1800s (30 minutes)
        # Message 1-4 are within 6 minutes -> session 1
        # Message 5-6 are after ~1 hour -> session 2
        engine = TelegramJsonIngestion(
            project_root=self.project_root,
            session_gap_seconds=1800.0,
            overwrite=True,
        )

        result = engine.process_file(input_file, self.test_output_dir)
        self.assertEqual(result.status, IngestionStatus.COMPLETED)

        messages_path = self.test_output_dir / "messages.jsonl"
        with open(messages_path, "r", encoding="utf-8") as f:
            messages = [json.loads(line) for line in f]

        self.assertEqual(messages[0]["provenance"]["session_id"], 1)
        self.assertEqual(messages[1]["provenance"]["session_id"], 1)
        self.assertEqual(messages[2]["provenance"]["session_id"], 1)
        self.assertEqual(messages[3]["provenance"]["session_id"], 1)
        self.assertEqual(messages[4]["provenance"]["session_id"], 2)
        self.assertEqual(messages[5]["provenance"]["session_id"], 2)

    def test_sessionization_disabled_by_default(self) -> None:
        """Test sessionization is disabled (session_id = None) when gap is not set."""
        input_file = self.fixtures_dir / "synthetic_direct_1to1.json"
        engine = TelegramJsonIngestion(project_root=self.project_root, session_gap_seconds=None, overwrite=True)

        result = engine.process_file(input_file, self.test_output_dir)
        self.assertEqual(result.status, IngestionStatus.COMPLETED)

        messages_path = self.test_output_dir / "messages.jsonl"
        with open(messages_path, "r", encoding="utf-8") as f:
            for line in f:
                msg = json.loads(line)
                self.assertIsNone(msg["provenance"]["session_id"])

    def test_determinism_byte_identical_rerun(self) -> None:
        """Determinism Invariant: Two independent runs on identical input produce byte-identical JSONL."""
        input_file = self.fixtures_dir / "synthetic_direct_1to1.json"

        out_dir_1 = pathlib.Path(tempfile.mkdtemp(dir=self.test_output_base))
        out_dir_2 = pathlib.Path(tempfile.mkdtemp(dir=self.test_output_base))

        try:
            engine1 = TelegramJsonIngestion(project_root=self.project_root, session_gap_seconds=1800.0)
            engine2 = TelegramJsonIngestion(project_root=self.project_root, session_gap_seconds=1800.0)

            res1 = engine1.process_file(input_file, out_dir_1)
            res2 = engine2.process_file(input_file, out_dir_2)

            self.assertEqual(res1.status, IngestionStatus.COMPLETED)
            self.assertEqual(res2.status, IngestionStatus.COMPLETED)

            bytes1 = (out_dir_1 / "messages.jsonl").read_bytes()
            bytes2 = (out_dir_2 / "messages.jsonl").read_bytes()

            hash1 = hashlib.sha256(bytes1).hexdigest()
            hash2 = hashlib.sha256(bytes2).hexdigest()

            self.assertEqual(hash1, hash2, "Repeated ingestion runs produced divergent byte streams.")
            self.assertEqual(bytes1, bytes2)
        finally:
            if out_dir_1.exists():
                safe_clean_child_fixture(
                    child_dir=out_dir_1,
                    approved_parent=self.test_output_base,
                )
            if out_dir_2.exists():
                safe_clean_child_fixture(
                    child_dir=out_dir_2,
                    approved_parent=self.test_output_base,
                )


if __name__ == "__main__":
    unittest.main()
