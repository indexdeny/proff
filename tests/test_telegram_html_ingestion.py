"""
Unit & Integration Test Suite for Telegram Desktop HTML Ingestion Adapter
Task: TZ-0066-jora-provenance-html-ingestion
Phase: PH-07 — Report Synthesis & Human Review
Governance: PGSM v1.0.0
Author: Antigravity Agent
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import pathlib
import tempfile
import unittest
from typing import Any, Dict, List

from pipeline.ingestion.telegram_html import (
    TelegramHtmlIngestion,
    HtmlIngestionResult,
    HtmlIngestionStatus,
)
from pipeline.ingestion.telegram_json import (
    TelegramJsonIngestion,
    IngestionStatus,
)
from project_state.tools.preflight_local_dialogue_candidate import (
    JoraMetadataAuthorizationGate,
)
from tests.fixture_lifecycle import safe_clean_child_fixture


class TestTelegramHtmlIngestion(unittest.TestCase):
    """
    Comprehensive test suite covering edge cases E66-01 through E66-24
    for the Telegram Desktop HTML ingestion adapter.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = pathlib.Path(__file__).resolve().parent.parent
        cls.fixtures_dir = cls.project_root / "tests" / "fixtures" / "tz0066"
        cls.schema_path = cls.project_root / "specifications" / "schemas" / "telegram_ingestion.schema.json"

        with open(cls.schema_path, "r", encoding="utf-8") as f:
            cls.schema_data = json.load(f)

    def setUp(self) -> None:
        self.test_output_base = self.project_root / "outputs" / "staging" / "tz0066_test_outputs"
        self.test_output_base.mkdir(parents=True, exist_ok=True)
        self.test_output_dir = pathlib.Path(tempfile.mkdtemp(dir=self.test_output_base))
        self.adapter = TelegramHtmlIngestion(project_root=self.project_root, overwrite=True)

    def tearDown(self) -> None:
        if hasattr(self, "test_output_dir") and self.test_output_dir.exists():
            safe_clean_child_fixture(
                child_dir=self.test_output_dir,
                approved_parent=self.test_output_base,
            )

    # -------------------------------------------------------------------------
    # Edge Cases E66-01 .. E66-24
    # -------------------------------------------------------------------------

    def test_e66_01_valid_single_page_html(self) -> None:
        """E66-01: Valid single-page Telegram Desktop HTML ingestion."""
        fixture_path = self.fixtures_dir / "synthetic_valid_single_page.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        self.assertEqual(result.records_read, 3)
        self.assertEqual(result.records_normalized, 3)
        self.assertEqual(result.records_rejected, 0)
        self.assertIn("messages_jsonl", result.output_files)

        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        self.assertTrue(norm_path.exists())

        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]
        self.assertEqual(len(messages), 3)

        # Message 1
        self.assertEqual(messages[0]["message_id"], 1001)
        self.assertEqual(messages[0]["author_ref"]["name"], "Alice Operator")
        self.assertEqual(messages[0]["text_plain"], "Hello, this is the first message.")

        # Message 2 (joined author)
        self.assertEqual(messages[1]["message_id"], 1002)
        self.assertEqual(messages[1]["author_ref"]["name"], "Alice Operator")
        self.assertEqual(messages[1]["text_plain"], "Joined follow-up message from Alice.")

        # Message 3 (reply)
        self.assertEqual(messages[2]["message_id"], 1003)
        self.assertEqual(messages[2]["author_ref"]["name"], "Bob Reviewer")
        self.assertEqual(messages[2]["reply_to_message_id"], 1001)
        self.assertEqual(messages[2]["message_type"], "reply")

    def test_e66_02_valid_multipage_export(self) -> None:
        """E66-02: Valid multi-page Telegram HTML export ingestion."""
        pages = [
            self.fixtures_dir / "synthetic_multipage_page1.html",
            self.fixtures_dir / "synthetic_multipage_page2.html",
        ]
        result = self.adapter.process_multipage_export(pages, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        self.assertEqual(result.records_read, 4)
        self.assertEqual(result.records_normalized, 4)

        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]
        self.assertEqual(len(messages), 4)

        # Strict ordering verification
        ids = [m["message_id"] for m in messages]
        self.assertEqual(ids, [2001, 2002, 2003, 2004])

    def test_e66_03_empty_html_export(self) -> None:
        """E66-03: Completely empty HTML export fail-closed handling."""
        fixture_path = self.fixtures_dir / "synthetic_empty.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.FAILED)
        self.assertTrue(any("EMPTY_WITH_REASON" in err for err in result.errors))

    def test_e66_04_malformed_html_export(self) -> None:
        """E66-04: Malformed HTML content graceful handling."""
        fixture_path = self.fixtures_dir / "synthetic_malformed.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        # Parser must not crash with uncaught exception
        self.assertIn(result.status, (HtmlIngestionStatus.COMPLETED, HtmlIngestionStatus.FAILED))
        if result.status == HtmlIngestionStatus.COMPLETED:
            self.assertGreaterEqual(result.records_normalized, 0)

    def test_e66_05_ru_quotation_verbatim(self) -> None:
        """E66-05: Russian Cyrillic quotation verbatim retention."""
        fixture_path = self.fixtures_dir / "synthetic_ru_ua_quotes.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        ru_msg = next((m for m in messages if m["message_id"] == 3002), None)
        self.assertIsNotNone(ru_msg)
        expected_ru = "Привет, Оксана! Да, всё в порядке & подтверждаю встречу в 18:30. Подготовил все отчёты <без искажений>."
        self.assertEqual(ru_msg["text_plain"], expected_ru)

    def test_e66_06_ua_quotation_verbatim(self) -> None:
        """E66-06: Ukrainian Cyrillic quotation verbatim retention."""
        fixture_path = self.fixtures_dir / "synthetic_ru_ua_quotes.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        ua_msg = next((m for m in messages if m["message_id"] == 3001), None)
        self.assertIsNotNone(ua_msg)
        expected_ua = 'Привіт! Як справи? Сьогодні о 18:30 буде зустріч щодо проекту "ПсихоПаспорт". Чи встигаєш на обговорення?'
        self.assertEqual(ua_msg["text_plain"], expected_ua)

    def test_e66_07_html_entities_lossless_extraction(self) -> None:
        """E66-07: Lossless HTML entities decoding into plain text."""
        fixture_path = self.fixtures_dir / "synthetic_ru_ua_quotes.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        ua_msg = next((m for m in messages if m["message_id"] == 3001), None)
        ru_msg = next((m for m in messages if m["message_id"] == 3002), None)
        self.assertIsNotNone(ua_msg)
        self.assertIsNotNone(ru_msg)

        # Verify lossless entity decoding in text_plain
        self.assertIn('"', ua_msg["text_plain"])
        self.assertIn('&', ru_msg["text_plain"])
        self.assertIn('<', ru_msg["text_plain"])
        self.assertIn('>', ru_msg["text_plain"])

        # Confirm source file contained the raw entities
        fixture_raw = fixture_path.read_text(encoding="utf-8")
        self.assertIn("&quot;", fixture_raw)
        self.assertIn("&amp;", fixture_raw)
        self.assertIn("&lt;", fixture_raw)
        self.assertIn("&gt;", fixture_raw)

    def test_e66_08_nested_formatting_order(self) -> None:
        """E66-08: Preserving textual order through deeply nested formatting elements."""
        fixture_path = self.fixtures_dir / "synthetic_nested_formatting.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        self.assertEqual(len(messages), 1)
        expected_text = "This is bold text, followed by italic, then fixed_code() and a link to documentation.\nHere is a second line after break."
        self.assertEqual(messages[0]["text_plain"].strip(), expected_text.strip())

    def test_e66_09_duplicate_message_id_detected(self) -> None:
        """E66-09: Duplicate message ID collision detection."""
        fixture_path = self.fixtures_dir / "synthetic_duplicate_ids.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.FAILED)
        self.assertTrue(any("Duplicate message_id '1001'" in err for err in result.errors))

    def test_e66_10_missing_message_id_handled(self) -> None:
        """E66-10: Missing message ID explicitly marked as unverified ID."""
        fixture_path = self.fixtures_dir / "synthetic_missing_id.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["message_id"], "UNVERIFIED_MSG_0")
        self.assertEqual(messages[0]["normalization_status"], "WARNING")
        self.assertTrue(any("has missing ID" in w for w in result.warnings))

    def test_e66_11_invalid_timestamp_marked_unverified(self) -> None:
        """E66-11: Malformed timestamp format marked unverified."""
        fixture_path = self.fixtures_dir / "synthetic_invalid_timestamp.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        self.assertEqual(len(messages), 1)
        self.assertIsNone(messages[0]["timestamp_utc"])
        self.assertTrue(any("Timestamp in message" in w for w in result.warnings))

    def test_e66_12_multipage_chronology_inversion_detected(self) -> None:
        """E66-12: Multi-page chronology inversion detected and flagged."""
        pages = [
            self.fixtures_dir / "synthetic_chronology_inversion_page1.html",
            self.fixtures_dir / "synthetic_chronology_inversion_page2.html",
        ]
        result = self.adapter.process_multipage_export(pages, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        self.assertTrue(any("CHRONOLOGY_INVERSION_DETECTED" in w for w in result.warnings))

    def test_e66_13_service_message_classification(self) -> None:
        """E66-13: Telegram service event message classification."""
        fixture_path = self.fixtures_dir / "synthetic_service_message.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["message_type"], "service")
        self.assertEqual(messages[0]["author_ref"]["type"], "system")

    def test_e66_14_reply_reference_preserved(self) -> None:
        """E66-14: In-reply-to anchor reference extraction."""
        fixture_path = self.fixtures_dir / "synthetic_reply_reference.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        reply_msg = next((m for m in messages if m["message_id"] == 3002), None)
        self.assertIsNotNone(reply_msg)
        self.assertEqual(reply_msg["reply_to_message_id"], 3001)
        self.assertEqual(reply_msg["message_type"], "reply")

    def test_e66_15_photo_attachment_ref_only(self) -> None:
        """E66-15: Photo attachment reference extraction without opening file."""
        fixture_path = self.fixtures_dir / "synthetic_attachments.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        photo_msg = next((m for m in messages if m["message_id"] == 4001), None)
        self.assertIsNotNone(photo_msg)
        self.assertGreater(len(photo_msg["media_refs"]), 0)

        photo_ref = next((r for r in photo_msg["media_refs"] if r["media_type"] == "photo"), None)
        self.assertIsNotNone(photo_ref)
        self.assertIsNone(photo_ref["media_sha256"])
        self.assertEqual(photo_ref["transcription_status"], "NOT_PROCESSED")

    def test_e66_16_voice_attachment_ref_only(self) -> None:
        """E66-16: Voice message attachment reference extraction without audio decoding."""
        fixture_path = self.fixtures_dir / "synthetic_attachments.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        voice_msg = next((m for m in messages if m["message_id"] == 4002), None)
        self.assertIsNotNone(voice_msg)
        voice_ref = next((r for r in voice_msg["media_refs"] if r["media_type"] == "voice_message"), None)
        self.assertIsNotNone(voice_ref)
        self.assertIsNone(voice_ref["media_sha256"])

    def test_e66_17_video_attachment_ref_only(self) -> None:
        """E66-17: Video file attachment reference extraction without demuxing."""
        fixture_path = self.fixtures_dir / "synthetic_attachments.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        video_msg = next((m for m in messages if m["message_id"] == 4003), None)
        self.assertIsNotNone(video_msg)
        video_ref = next((r for r in video_msg["media_refs"] if r["media_type"] == "video_file"), None)
        self.assertIsNotNone(video_ref)
        self.assertIsNone(video_ref["media_sha256"])

    def test_e66_18_relative_path_traversal_rejected(self) -> None:
        """E66-18: Relative directory traversal in attachment path rejected."""
        fixture_path = self.fixtures_dir / "synthetic_unsafe_traversal.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        msg = messages[0]
        self.assertTrue(any(m["media_status"] == "ATTACHMENT_REFERENCE_REJECTED" for m in msg["media_refs"]))
        self.assertEqual(msg["normalization_status"], "WARNING")

    def test_e66_19_external_url_blocked(self) -> None:
        """E66-19: External HTTP/HTTPS URLs marked blocked with zero network access."""
        fixture_path = self.fixtures_dir / "synthetic_external_url.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        msg = messages[0]
        ext_ref = next((m for m in msg["media_refs"] if m["media_type"] == "external_url"), None)
        self.assertIsNotNone(ext_ref)
        self.assertEqual(ext_ref["media_status"], "EXTERNAL_LINK_BLOCKED")

    def test_e66_20_embedded_javascript_suppressed(self) -> None:
        """E66-20: Embedded JavaScript execution suppression and script text exclusion."""
        fixture_path = self.fixtures_dir / "synthetic_embedded_js.html"
        result = self.adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.COMPLETED)
        norm_path = pathlib.Path(result.output_files["messages_jsonl"])
        messages = [json.loads(line) for line in norm_path.read_text(encoding="utf-8").strip().split("\n")]

        msg = messages[0]
        self.assertNotIn("injected_variable", msg["text_plain"])
        self.assertNotIn("XSS attempt", msg["text_plain"])
        self.assertEqual(msg["text_plain"].strip(), "Text following script tag.")

    def test_e66_21_oversized_html_rejected(self) -> None:
        """E66-21: Oversized HTML document exceeds limit and fails closed."""
        custom_adapter = TelegramHtmlIngestion(project_root=self.project_root)
        custom_adapter.MAX_FILE_SIZE_BYTES = 100

        fixture_path = self.fixtures_dir / "synthetic_valid_single_page.html"
        result = custom_adapter.process_file(fixture_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.FAILED)
        self.assertTrue(any("LIMIT_REJECT" in err for err in result.errors))

    def test_e66_22_json_ingestion_regression(self) -> None:
        """E66-22: Existing Telegram JSON ingestion regression passes untouched."""
        json_adapter = TelegramJsonIngestion(project_root=self.project_root, overwrite=True)
        json_fixture = self.project_root / "tests" / "fixtures" / "telegram" / "synthetic_direct_1to1.json"
        result = json_adapter.process_file(json_fixture, output_dir=self.test_output_dir)

        self.assertEqual(result.status, IngestionStatus.COMPLETED)
        self.assertEqual(result.records_read, 6)
        self.assertEqual(result.records_normalized, 6)

    def test_e66_23_agent_attestation_rejects_human_proof(self) -> None:
        """E66-23: Agent-generated attestation cannot grant human consent or content scope."""
        gate = JoraMetadataAuthorizationGate(project_root=self.project_root)

        # Attestation claiming content scope must be rejected under FR-66-02
        agent_attestation = {
            "candidate_id": "jora",
            "owner_confirmation": "CONFIRMED",
            "scope": "CONTENT",
            "valid_until_utc": "2026-11-20T00:00:00Z",
            "provenance": "PROVISIONAL_OWNER_PROMPTED",
        }
        verdict = gate.evaluate_attestation_record(
            candidate_id="jora",
            attestation_data=agent_attestation,
            current_time_iso="2026-11-19T03:00:00Z",
        )
        self.assertEqual(verdict, "NO_SCOPE_ESCALATION")

    def test_e66_24_unauthorized_real_html_denied(self) -> None:
        """E66-24: Unauthorized access to real HTML exports denied fail-closed before I/O."""
        real_forbidden_path = self.project_root / "tg_save" / "jora" / "messages.html"
        result = self.adapter.process_file(real_forbidden_path, output_dir=self.test_output_dir)

        self.assertEqual(result.status, HtmlIngestionStatus.BLOCKED_PRIVACY)
        self.assertTrue(any("tg_save" in err for err in result.errors))


if __name__ == "__main__":
    unittest.main()
