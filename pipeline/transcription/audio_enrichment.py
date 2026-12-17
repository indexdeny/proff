"""Reproducible audio evidence enrichment for PsychoPassport analytical reports (TZ-0078)."""

from __future__ import annotations

import json
import pathlib
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List

AUDIO_SECTION_START = "<!-- AUDIO_EVIDENCE_START -->"
AUDIO_SECTION_END = "<!-- AUDIO_EVIDENCE_END -->"


def _upsert_marked_section(path: pathlib.Path, section_md: str) -> None:
    """Idempotently insert or replace the AUDIO_EVIDENCE section in a markdown file."""
    wrapped = f"{AUDIO_SECTION_START}\n{section_md.strip()}\n{AUDIO_SECTION_END}\n"
    if not path.is_file():
        return
    existing = path.read_text(encoding="utf-8")
    pattern = re.compile(
        re.escape(AUDIO_SECTION_START) + r".*?" + re.escape(AUDIO_SECTION_END) + r"\n?",
        re.S,
    )
    if pattern.search(existing):
        updated = pattern.sub(wrapped, existing, count=1)
    else:
        sep = "\n\n---\n\n" if not existing.endswith("\n\n") else "---\n\n"
        updated = existing.rstrip() + sep + wrapped
    path.write_text(updated, encoding="utf-8")


def _format_quote_bullets(rows: List[Dict[str, Any]], limit: int = 8) -> List[str]:
    """Select representative verbatim quotes across different pages/timestamps."""
    transcribed = [r for r in rows if r.get("status") == "TRANSCRIBED" and str(r.get("transcript_text") or "").strip()]
    if not transcribed:
        return ["- *Транскрибированные голосовые сообщения с достаточной уверенностью отсутствуют.*"]
    step = max(1, len(transcribed) // limit)
    picked = transcribed[::step][:limit]
    lines: List[str] = []
    for r in picked:
        txt = str(r["transcript_text"]).strip().replace("\n", " ")
        segs = r.get("segments") or []
        t_start = segs[0].get("start", 0.0) if segs else 0.0
        t_end = segs[-1].get("end", r.get("duration_sec", 0.0)) if segs else r.get("duration_sec", 0.0)
        lines.append(
            f"- `[{r.get('source_file')} | id={r.get('message_id')} | {r.get('timestamp_raw')} | "
            f"{t_start:.1f}–{t_end:.1f}s | lang={r.get('language')} | "
            f"audio_speaker={r.get('audio_speaker', 'UNVERIFIED')} | qa={r.get('qa_status', 'NOT_HUMAN_VERIFIED')}]`: "
            f"«{txt}»"
        )
    return lines


def _build_participant_section(author_name: str, rows: List[Dict[str, Any]], coverage: Dict[str, Any]) -> str:
    status_counts = Counter(r.get("status") for r in rows)
    lang_counts = Counter(r.get("language") for r in rows if r.get("language"))
    total_dur = sum(float(r.get("duration_sec") or 0.0) for r in rows)
    transcribed_rows = [r for r in rows if r.get("status") == "TRANSCRIBED"]
    word_count = sum(len(re.findall(r"\S+", str(r.get("transcript_text") or ""))) for r in transcribed_rows)
    multi_speaker = sum(1 for r in rows if r.get("multiple_speakers_possible"))

    lines = [
        f"## AUDIO_EVIDENCE — Голосовые и аудиосообщения (`telegram_sender`: {author_name})",
        "",
        "> [!IMPORTANT]",
        "> **Ограничение атрибуции спикера (`telegram_sender != audio_speaker`):** Отправитель сообщения в Telegram "
        f"(`{author_name}`) не является доказанным диктором в аудиофайле (`audio_speaker: UNVERIFIED`). "
        "Аудиозапись может содержать пересланное голосовое сообщение, запись третьего лица или фоновую речь. "
        "Голосовая биометрия, детекция лжи и клинические выводы не применялись (`deception_signal: unverified`, `qa_status: NOT_HUMAN_VERIFIED`).",
        "",
        "### Количественные показатели аудиослоя",
        f"- **Всего аудиовложений от отправителя `{author_name}`:** {len(rows)} (из {coverage.get('total_input_files', 0)} по корпусу)",
        f"- **Статусы транскрибации:** `TRANSCRIBED`={status_counts.get('TRANSCRIBED', 0)}, "
        f"`LOW_CONFIDENCE`={status_counts.get('LOW_CONFIDENCE', 0)}, "
        f"`NO_SPEECH`={status_counts.get('NO_SPEECH', 0)}, "
        f"`DECODE_ERROR`={status_counts.get('DECODE_ERROR', 0)}, "
        f"`MODEL_ERROR`={status_counts.get('MODEL_ERROR', 0)}, "
        f"`MISSING_FILE`={status_counts.get('MISSING_FILE', 0)}",
        f"- **Суммарная длительность аудио:** {total_dur:.1f} сек ({total_dur / 60.0:.1f} мин)",
        f"- **Слов в уверенно транскрибированных записях (`TRANSCRIBED`):** {word_count}",
        f"- **Распределение языков (`faster-whisper` auto-detect):** {dict(lang_counts) if lang_counts else 'нет данных'}",
        f"- **Флаг `multiple_speakers_possible` (пауза >= 2.5s):** {multi_speaker}",
        "",
        "### Примеры дословных транскриптов (выборка)",
        *_format_quote_bullets(rows, limit=8),
    ]
    return "\n".join(lines)


def enrich_corpus_reports_with_audio(output_dir: pathlib.Path | str) -> Dict[str, Any]:
    """Enrich the three PsychoPassport markdown reports and write AUDIO_ANALYSIS_ADDENDUM.md."""
    out_p = pathlib.Path(output_dir).resolve()
    cov_path = out_p / "STT_COVERAGE.json"
    jsonl_path = out_p / "stt_transcripts.jsonl"
    if not cov_path.is_file() or not jsonl_path.is_file():
        raise FileNotFoundError(f"STT_ARTIFACTS_MISSING in '{out_p}'")

    coverage = json.loads(cov_path.read_text(encoding="utf-8"))
    rows = [
        json.loads(line)
        for line in jsonl_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    by_sender: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_sender[str(r.get("telegram_sender") or "UNKNOWN")].append(r)

    jora_rows: List[Dict[str, Any]] = []
    pixel_rows: List[Dict[str, Any]] = []
    for sender, s_rows in by_sender.items():
        if sender.startswith("Participant_A"):
            jora_rows.extend(s_rows)
        elif sender.startswith("Pixel"):
            pixel_rows.extend(s_rows)

    _upsert_marked_section(
        out_p / "PSYCHOLOGICAL_PASSPORT_JORA.md",
        _build_participant_section("Participant_A", jora_rows, coverage),
    )
    _upsert_marked_section(
        out_p / "PSYCHOLOGICAL_PASSPORT_PIXEL.md",
        _build_participant_section("Pixel", pixel_rows, coverage),
    )

    rel_lines = [
        "## AUDIO_EVIDENCE — Сравнительный аудиослой (`STT_COVERAGE`)",
        "",
        f"- **Модель:** `{coverage.get('model_id')}` (строго офлайн, `local_files_only=True`)",
        f"- **Покрытие 151/151 (`conservation_ok={coverage.get('conservation_ok')}`):** "
        f"`TRANSCRIBED`={coverage.get('transcribed')}, `LOW_CONFIDENCE`={coverage.get('low_confidence')}, "
        f"`NO_SPEECH`={coverage.get('no_speech')}, `DECODE_ERROR`={coverage.get('decode_error')}, "
        f"`MODEL_ERROR`={coverage.get('model_error')}, `MISSING_FILE`={coverage.get('missing_file')}",
        f"- **Общая длительность аудио в корпусе:** {coverage.get('total_duration_sec', 0.0):.1f} сек "
        f"({float(coverage.get('total_duration_sec', 0.0)) / 60.0:.1f} мин)",
        f"- **Распределение по `telegram_sender`:** {coverage.get('telegram_sender_distribution')}",
        f"- **Языки речи:** {coverage.get('language_distribution')}",
        f"- **Асимметрия голосового канала:** `Participant_A` отправил {len(jora_rows)} аудиовложений "
        f"({sum(float(r.get('duration_sec') or 0.0) for r in jora_rows):.1f} сек), "
        f"`Pixel` отправил {len(pixel_rows)} аудиовложений "
        f"({sum(float(r.get('duration_sec') or 0.0) for r in pixel_rows):.1f} сек).",
        "- **Методологическое ограничение:** `telegram_sender != audio_speaker` (`audio_speaker: UNVERIFIED`), "
        "`qa_status: NOT_HUMAN_VERIFIED`, `deception_signal: unverified`.",
    ]
    _upsert_marked_section(out_p / "RELATIONSHIP_AND_COMMUNICATION_ANALYSIS.md", "\n".join(rel_lines))

    addendum_lines = [
        "# AUDIO_ANALYSIS_ADDENDUM — Офлайн-транскрибация аудиокорпуса `tg_saves/jora`",
        "",
        "\n".join(rel_lines),
        "",
        "---",
        "",
        _build_participant_section("Participant_A", jora_rows, coverage),
        "",
        "---",
        "",
        _build_participant_section("Pixel", pixel_rows, coverage),
        "",
    ]
    (out_p / "AUDIO_ANALYSIS_ADDENDUM.md").write_text("\n".join(addendum_lines), encoding="utf-8")
    return {
        "updated_reports": [
            "PSYCHOLOGICAL_PASSPORT_JORA.md",
            "PSYCHOLOGICAL_PASSPORT_PIXEL.md",
            "RELATIONSHIP_AND_COMMUNICATION_ANALYSIS.md",
            "AUDIO_ANALYSIS_ADDENDUM.md",
        ],
        "jora_audio_count": len(jora_rows),
        "pixel_audio_count": len(pixel_rows),
    }


def apply_pixel_audio_confirmation_and_repair(output_dir: pathlib.Path | str) -> Dict[str, Any]:
    """FR-80-01, FR-80-02, FR-80-03, FR-80-16: Apply scoped Pixel USER_CONFIRMED, repair audio_40/103 timestamps, and write PIXEL_AUDIO_TRANSCRIPTS.md."""
    out_p = pathlib.Path(output_dir).resolve()
    inv_path = out_p / "AUDIO_ATTACHMENT_INVENTORY.json"
    jsonl_path = out_p / "stt_transcripts.jsonl"
    if not inv_path.is_file() or not jsonl_path.is_file():
        raise FileNotFoundError(f"AUDIO_ARTIFACTS_MISSING in '{out_p}'")

    inv_items = json.loads(inv_path.read_text(encoding="utf-8"))
    pixel_inv_ids = [item["message_id"] for item in inv_items if item.get("author") == "Pixel"]
    if len(pixel_inv_ids) != 148:
        raise ValueError(f"PIXEL_AUDIO_SCOPE_MISMATCH: expected 148 Pixel audio items in inventory, got {len(pixel_inv_ids)}")

    rows = [json.loads(l) for l in jsonl_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    repaired_timestamps: List[str] = []
    multi_speaker_ids: List[Any] = []
    pixel_rows: List[Dict[str, Any]] = []

    updated_rows: List[Dict[str, Any]] = []
    for r in rows:
        rec = dict(r)
        dur = float(rec.get("duration_sec") or 0.0)
        segs = list(rec.get("segments") or [])
        ts_fixed = False
        for s in segs:
            if float(s.get("end", 0.0)) > dur:
                s["end"] = round(dur, 3)
                ts_fixed = True
        if ts_fixed:
            rec["segments"] = segs
            rec["timestamp_repair_note"] = f"Clamped Whisper trailing segment end to container duration ({dur:.3f}s)."
            repaired_timestamps.append(str(rec.get("audio_rel_path")))

        rec["transcript_quality_status"] = "AUTOMATED_NOT_HUMAN_VERIFIED"
        rec["transcription_model"] = rec.get("model_id", "faster-whisper-small")
        rec["source_audio_sha256"] = rec.get("audio_sha256")
        rec["source_message_id"] = rec.get("message_id")

        if rec.get("telegram_sender") == "Pixel" and rec.get("message_id") in pixel_inv_ids:
            rec["audio_speaker"] = "Pixel"
            rec["speaker_attribution_status"] = "USER_CONFIRMED"
            rec["speaker_confirmation_source"] = "CURRENT_OWNER_INSTRUCTION"
            rec["independent_identity_verification"] = "NOT_PERFORMED"
            if rec.get("multiple_speakers_possible"):
                rec["speaker_segment_exception"] = "MULTIPLE_SPEAKERS_POSSIBLE: pause >= 2.5s; verify non-Pixel segments before attributing."
                multi_speaker_ids.append(rec.get("message_id"))
            pixel_rows.append(rec)
        else:
            rec["audio_speaker"] = "UNVERIFIED"
            rec["speaker_attribution_status"] = "UNVERIFIED"
            rec["speaker_confirmation_source"] = "NONE"
            rec["independent_identity_verification"] = "NOT_PERFORMED"

        updated_rows.append(rec)

    jsonl_path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in updated_rows) + "\n",
        encoding="utf-8",
    )

    manifest = {
        "contract_version": "1.0.0",
        "confirmation_type": "USER_CONFIRMED",
        "confirmed_speaker": "Pixel",
        "independent_identity_verification": "NOT_PERFORMED",
        "scope": {
            "source_chat": "jora",
            "modality": "audio",
            "expected_sender": "Pixel",
            "expected_count": 148,
            "verified_count": len(pixel_rows),
            "message_ids": pixel_inv_ids,
        },
        "source": "CURRENT_OWNER_INSTRUCTION",
        "multiple_speakers_possible_exceptions": multi_speaker_ids,
        "repaired_timestamp_files": repaired_timestamps,
        "non_inherited_modalities": ["video_files", "round_video_messages", "jora_audio_3"],
    }
    (out_p / "PIXEL_SPEAKER_CONFIRMATION_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    # Generate full PIXEL_AUDIO_TRANSCRIPTS.md (FR-80-03)
    md_lines = [
        "# PIXEL_AUDIO_TRANSCRIPTS — Полный реестр 148 голосовых сообщений Pixel",
        "",
        "**Говорящий: Pixel — подтверждено пользователем (`USER_CONFIRMED`, `CURRENT_OWNER_INSTRUCTION`, `independent_identity_verification: NOT_PERFORMED`).**",
        "**Точность транскрипции: автоматическое распознавание, не проверено вручную (`AUTOMATED_NOT_HUMAN_VERIFIED`).**",
        f"**Всего записей:** `{len(pixel_rows)}` / `148` | **Исключения `multiple_speakers_possible`:** `{len(multi_speaker_ids)}`",
        "",
        "---",
        "",
    ]
    for idx, r in enumerate(pixel_rows, start=1):
        segs = r.get("segments") or []
        seg_summary = "; ".join(f"[{s.get('start', 0.0):.2f}–{s.get('end', 0.0):.2f}s]" for s in segs[:12])
        if len(segs) > 12:
            seg_summary += f" (+{len(segs) - 12} segments)"
        full_tx = str(r.get("transcript_text") or "").strip()
        warn_parts: List[str] = []
        if r.get("multiple_speakers_possible"):
            warn_parts.append("MULTIPLE_SPEAKERS_POSSIBLE (pause >= 2.5s)")
        if r.get("language") != "ru":
            warn_parts.append(f"LANGUAGE_OUTLIER ({r.get('language')}, prob={r.get('language_probability')})")
        if r.get("timestamp_repair_note"):
            warn_parts.append(f"REPAIRED_TS ({r.get('timestamp_repair_note')})")
        warn_str = "; ".join(warn_parts) if warn_parts else "NONE"
        ev_id = f"aud_{r.get('message_id')}_{(r.get('source_audio_sha256') or '')[:10]}"

        md_lines.extend([
            f"### Audio {idx:03d}",
            "",
            f"- **Telegram message:** `{r.get('message_id')}` (`{r.get('source_file')}`)",
            f"- **Date:** `{r.get('timestamp_raw')}`",
            f"- **File:** `{r.get('audio_rel_path')}` (`sha256={r.get('source_audio_sha256')}`)",
            f"- **Sender:** `{r.get('telegram_sender')}` | **Speaker:** `{r.get('audio_speaker')}`",
            f"- **Speaker status:** `{r.get('speaker_attribution_status')}` (`{r.get('speaker_confirmation_source')}`)",
            f"- **Transcript QA:** `{r.get('transcript_quality_status')}` | **Model:** `{r.get('transcription_model')}`",
            f"- **Duration:** `{r.get('duration_sec')}s` | **Language:** `{r.get('language')}` (`prob={r.get('language_probability')}`) | **Status:** `{r.get('status')}`",
            f"- **Warnings:** {warn_str}",
            f"- **Segment timestamps:** {seg_summary or 'NONE'}",
            f"- **Evidence anchor:** `{ev_id}`",
            "",
            "**Transcript:**",
            "",
            f"> {full_tx}" if full_tx else f"> [{r.get('status')}: {r.get('error_detail')}]",
            "",
        ])

    (out_p / "PIXEL_AUDIO_TRANSCRIPTS.md").write_text("\n".join(md_lines), encoding="utf-8")
    return {
        "pixel_audio_confirmed": len(pixel_rows),
        "repaired_timestamps": repaired_timestamps,
        "multi_speaker_exceptions": len(multi_speaker_ids),
    }
