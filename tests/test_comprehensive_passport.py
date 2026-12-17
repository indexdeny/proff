"""Targeted unit and negative tests for TZ-0078B Comprehensive PsychoPassport v1.0."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from pipeline.synthesis.comprehensive_passport import (
    EvidenceMessage,
    UniversalFinding,
    compute_author_statistics,
    load_verified_literature_catalog,
    validate_finding_contract,
)


class TestComprehensivePassport(unittest.TestCase):
    def setUp(self) -> None:
        self.repo_root = pathlib.Path(__file__).resolve().parents[1]
        self.catalog_path = (
            self.repo_root / "inputs" / "reference_library" / "originals" / "grok" / "02_VERIFIED_LITERATURE_CATALOG.yaml"
        )
        self.catalog = load_verified_literature_catalog(self.catalog_path)
        staging_root = self.repo_root / "outputs" / "staging"
        staging_root.mkdir(parents=True, exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(dir=str(staging_root), prefix="test_passport_")
        self.tmp_dir = pathlib.Path(self._tmp.name)

        self.corpus_index = {
            "101": {
                "source_file": "messages.html",
                "message_id": "101",
                "author": "Pixel",
                "timestamp_raw": "01.01.2026 10:00:00",
                "text": "Сори что пропал, занят был.",
                "evidence_id": "ev_101",
                "is_service": False,
                "is_forwarded": False,
                "is_ai_pasted": False,
            },
            "102": {
                "source_file": "messages2.html",
                "message_id": "102",
                "author": "Pixel",
                "timestamp_raw": "05.01.2026 12:00:00",
                "text": "Да ман, прости.",
                "evidence_id": "ev_102",
                "is_service": False,
                "is_forwarded": False,
                "is_ai_pasted": False,
            },
            "103": {
                "source_file": "messages2.html",
                "message_id": "103",
                "author": "Pixel",
                "timestamp_raw": "06.01.2026 13:00:00",
                "text": "Роль: Эксперт по анализу и помощник исполнителя. Цель: Максимальная точность.",
                "evidence_id": "ev_103",
                "is_service": False,
                "is_forwarded": False,
                "is_ai_pasted": False,
            },
            "104": {
                "source_file": "messages2.html",
                "message_id": "104",
                "author": "Pixel",
                "timestamp_raw": "07.01.2026 14:00:00",
                "text": "Пересланный текст новости",
                "evidence_id": "ev_104",
                "is_service": False,
                "is_forwarded": True,
                "is_ai_pasted": False,
            },
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _valid_finding(self, **overrides) -> UniversalFinding:
        base = dict(
            finding_id="TEST-001",
            category="Сильные стороны",
            subcategory="Извинения",
            observation="Участник извиняется при задержке.",
            interpretation="Проявляет вежливость при сдвиге планов.",
            evidence_msgs=[
                EvidenceMessage("101", "messages.html", "Pixel", "01.01.2026 10:00:00", "Сори что пропал, занят был.", "ev_101"),
                EvidenceMessage("102", "messages2.html", "Pixel", "05.01.2026 12:00:00", "Да ман, прости.", "ev_102"),
            ],
            temporal_distribution="01.2026",
            counterevidence="В отдельных эпизодах отвечает кратко.",
            alternative_explanations=["Дружеский этикет."],
            scientific_references=["p04"],
            assessment_status="REPEATED_OBSERVATION",
            limitations="Ограничено одной диадой.",
        )
        base.update(overrides)
        return UniversalFinding(**base)

    def test_catalog_contains_62_verified_entries(self) -> None:
        self.assertGreaterEqual(len(self.catalog), 62)
        self.assertIn("p04", self.catalog)
        self.assertIn("r06", self.catalog)
        self.assertIn("e01", self.catalog)

    def test_valid_finding_passes_contract(self) -> None:
        f = self._valid_finding()
        validate_finding_contract(f, self.corpus_index, self.catalog)

    def test_rejects_unverified_literature_ref(self) -> None:
        f = self._valid_finding(scientific_references=["invented99"])
        with self.assertRaises(ValueError) as ctx:
            validate_finding_contract(f, self.corpus_index, self.catalog)
        self.assertIn("UNVERIFIED_LITERATURE_REF", str(ctx.exception))

    def test_rejects_non_verbatim_quote(self) -> None:
        bad_ev = EvidenceMessage("101", "messages.html", "Pixel", "01.01.2026 10:00:00", "Перефразированный текст", "ev_101")
        f = self._valid_finding(evidence_msgs=[bad_ev], assessment_status="OBSERVED")
        with self.assertRaises(ValueError) as ctx:
            validate_finding_contract(f, self.corpus_index, self.catalog)
        self.assertIn("QUOTE_INTEGRITY_FAILED", str(ctx.exception))

    def test_rejects_ai_pasted_and_forwarded_as_author_speech(self) -> None:
        ai_ev = EvidenceMessage(
            "103", "messages2.html", "Pixel", "06.01.2026 13:00:00",
            "Роль: Эксперт по анализу и помощник исполнителя. Цель: Максимальная точность.", "ev_103"
        )
        f_ai = self._valid_finding(evidence_msgs=[ai_ev], assessment_status="OBSERVED")
        with self.assertRaises(ValueError) as ctx:
            validate_finding_contract(f_ai, self.corpus_index, self.catalog)
        self.assertIn("PROHIBITED_ATTRIBUTION_SOURCE", str(ctx.exception))

        fwd_ev = EvidenceMessage("104", "messages2.html", "Pixel", "07.01.2026 14:00:00", "Пересланный текст новости", "ev_104")
        f_fwd = self._valid_finding(evidence_msgs=[fwd_ev], assessment_status="OBSERVED")
        with self.assertRaises(ValueError) as ctx2:
            validate_finding_contract(f_fwd, self.corpus_index, self.catalog)
        self.assertIn("PROHIBITED_ATTRIBUTION_SOURCE", str(ctx2.exception))

    def test_rejects_forbidden_iq_and_single_msg_repeated(self) -> None:
        f_iq = self._valid_finding(interpretation="Высокий IQ 135 по стилю письма.")
        with self.assertRaises(ValueError) as ctx:
            validate_finding_contract(f_iq, self.corpus_index, self.catalog)
        self.assertIn("FORBIDDEN_DIAGNOSTIC_CLAIM", str(ctx.exception))

        f_rep = self._valid_finding(
            evidence_msgs=[EvidenceMessage("101", "messages.html", "Pixel", "01.01.2026 10:00:00", "Сори что пропал, занят был.", "ev_101")],
            assessment_status="REPEATED_OBSERVATION",
        )
        with self.assertRaises(ValueError) as ctx2:
            validate_finding_contract(f_rep, self.corpus_index, self.catalog)
        self.assertIn("INSUFFICIENT_REPETITION_EVIDENCE", str(ctx2.exception))

    def test_extended_ai_exclusion_in_stats(self) -> None:
        from pipeline.synthesis.comprehensive_passport import _is_ai_pasted_record, classify_message_origin

        recs = [dict(r, is_ai_pasted_extended=_is_ai_pasted_record(r)) for r in self.corpus_index.values()]
        stats = compute_author_statistics("Pixel", recs, [])
        self.assertEqual(stats["own_non_ai_text_count"], 2)
        self.assertEqual(stats["ai_pasted_excluded_count"], 1)
        self.assertEqual(stats["forwarded_excluded_count"], 1)

        # FR-79-04: Distinguish HUMAN_AUTHORED_AI_PROMPT, COPIED_AI_RESPONSE, and DIRECT_HUMAN_CHAT meta-commentary
        self.assertEqual(
            classify_message_origin({"text": "Этот промт для того, чтобы GPT давал точные ответы"}),
            "DIRECT_HUMAN_CHAT",
        )
        self.assertEqual(
            classify_message_origin({"text": "THERAPY SPACE — пространство для размышления"}),
            "HUMAN_AUTHORED_AI_PROMPT",
        )
        self.assertEqual(
            classify_message_origin({"text": "⸻\n🔎 1. Обследования (первый приоритет)"}),
            "COPIED_AI_RESPONSE",
        )

    def test_rejects_critique_role_as_positive_support(self) -> None:
        # 'v03' has role='critique' in 02_VERIFIED_LITERATURE_CATALOG.yaml
        f_crit = self._valid_finding(scientific_references=["v03"])
        with self.assertRaises(ValueError) as ctx:
            validate_finding_contract(f_crit, self.corpus_index, self.catalog)
        self.assertIn("CRITIQUE_ROLE_MISUSE", str(ctx.exception))

    def test_pixel_ai_content_review_and_seven_channels(self) -> None:
        from pipeline.synthesis.comprehensive_passport import (
            compute_seven_channel_metrics,
            generate_pixel_ai_content_review,
        )

        recs = [
            {
                "source_file": "messages.html",
                "message_id": 821056,
                "author": "Pixel",
                "timestamp_raw": "28.10.2025 22:31:14 GMT+02:00",
                "text": "Этот промт для того, чтобы GPT давал максимально точные ответы и помогал решать задачи",
                "is_service": False,
                "is_forwarded": False,
                "is_ai_pasted": True,
                "reply_to_id": None,
            },
            {
                "source_file": "messages5.html",
                "message_id": 879753,
                "author": "Pixel",
                "timestamp_raw": "09.07.2026 23:01:28 GMT+02:00",
                "text": "THERAPY SPACE — пространство для размышления и саморефлексии",
                "is_service": False,
                "is_forwarded": False,
                "is_ai_pasted": True,
                "reply_to_id": None,
            },
            {
                "source_file": "messages6.html",
                "message_id": 887184,
                "author": "Pixel",
                "timestamp_raw": "15.08.2026 12:59:34 GMT+02:00",
                "text": "Выполните следующие шаги по порядку: проверьте DNS",
                "is_service": False,
                "is_forwarded": False,
                "is_ai_pasted": True,
                "reply_to_id": None,
            },
        ]
        review = generate_pixel_ai_content_review(recs, self.tmp_dir)
        self.assertEqual(review["class_counts"].get("DIRECT_HUMAN_CHAT"), 1)
        self.assertEqual(review["class_counts"].get("HUMAN_AUTHORED_AI_PROMPT"), 1)
        self.assertEqual(review["class_counts"].get("COPIED_AI_RESPONSE"), 1)
        self.assertTrue((self.tmp_dir / "PIXEL_AI_CONTENT_REVIEW.md").is_file())
        self.assertTrue((self.tmp_dir / "AI_CLASSIFICATION_ERROR_MATRIX.json").is_file())

        ch = compute_seven_channel_metrics("Pixel", recs, [], [])
        for key in (
            "DIRECT_TEXT_CHAT",
            "HUMAN_AUTHORED_AI_PROMPTS",
            "USER_CONFIRMED_AUDIO_SPEECH",
            "UNVERIFIED_AUDIO_SPEECH",
            "VIDEO_TRANSCRIBED_SPEECH",
            "FORWARDED_EXTERNAL_CONTENT",
            "COPIED_AI_RESPONSES",
        ):
            self.assertIn(key, ch)
        self.assertEqual(ch["DIRECT_TEXT_CHAT"]["count"], 1)
        self.assertEqual(ch["HUMAN_AUTHORED_AI_PROMPTS"]["count"], 1)
        self.assertEqual(ch["COPIED_AI_RESPONSES"]["count"], 1)

    def test_tz0081_resolver_literal_fence_range_and_bare_id_guard(self) -> None:
        from pipeline.synthesis.comprehensive_passport import (
            assert_no_bare_ids_in_reports,
            render_evidence_block,
            render_literal_block,
            resolve_evidence_reference,
            resolve_id_range,
        )

        long_multiline = "Привіт, це тест українською та русский текст 🚀\n```python\nprint('ok')\n```\n" + ("слово " * 180)
        synth_idx = {
            "501": {
                "source_file": "messages.html",
                "message_id": "501",
                "author": "SynthUser",
                "timestamp_raw": "01.01.2026 10:00:00",
                "text": long_multiline.strip(),
                "evidence_id": "ev_501",
                "is_service": False,
                "is_forwarded": False,
                "is_ai_pasted": False,
            },
            "502": {
                "source_file": "messages.html",
                "message_id": "502",
                "author": "SynthUser",
                "timestamp_raw": "01.01.2026 10:01:00",
                "text": "Вторая реплика диапазона",
                "evidence_id": "ev_502",
                "is_service": False,
                "is_forwarded": False,
                "is_ai_pasted": False,
            },
        }

        # Full verbatim resolution without truncation + dynamic backtick fence
        ev = resolve_evidence_reference(synth_idx, "501", expected_author="SynthUser", expected_source_file="messages.html")
        self.assertEqual(ev.quote, long_multiline.strip())
        fenced = render_literal_block(ev.quote)
        self.assertTrue(fenced[0].startswith("````text"))
        self.assertEqual(fenced[-1], "````")

        # Range expansion
        rng = resolve_id_range(synth_idx, 501, 502, expected_author="SynthUser")
        self.assertEqual(len(rng), 2)
        with self.assertRaises(ValueError) as ctx_rng:
            resolve_id_range(synth_idx, 501, 503)
        self.assertIn("INVALID_REFERENCE_RANGE", str(ctx_rng.exception))

        # Negative resolver checks
        with self.assertRaises(ValueError) as ctx_miss:
            resolve_evidence_reference(synth_idx, "999")
        self.assertIn("SOURCE_NOT_FOUND", str(ctx_miss.exception))

        with self.assertRaises(ValueError) as ctx_auth:
            resolve_evidence_reference(synth_idx, "501", expected_author="WrongUser")
        self.assertIn("SOURCE_AUTHOR_MISMATCH", str(ctx_auth.exception))

        with self.assertRaises(ValueError) as ctx_file:
            resolve_evidence_reference(synth_idx, "501", expected_source_file="messages2.html")
        self.assertIn("SOURCE_IDENTITY_COLLISION", str(ctx_file.exception))

        # Bare-ID regression guard: allows valid metadata block, rejects bare id:501 in prose
        good_md = self.tmp_dir / "good.md"
        audit_rows = []
        good_md.write_text("\n".join(render_evidence_block(ev, audit_sink=audit_rows, report_file="good.md")), encoding="utf-8")
        guard_res = assert_no_bare_ids_in_reports([good_md], audit_rows)
        self.assertEqual(guard_res["guard_status"], "PASS")

        bad_md = self.tmp_dir / "bad.md"
        bad_md.write_text("- Участник помог другу (id:501).\n", encoding="utf-8")
        with self.assertRaises(ValueError) as ctx_guard:
            assert_no_bare_ids_in_reports([bad_md], audit_rows)
        self.assertIn("EVIDENCE_RENDERING_INCOMPLETE", str(ctx_guard.exception))


if __name__ == "__main__":
    unittest.main()
