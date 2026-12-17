"""Offline Speech-To-Text (STT) adapter and resumable batch runner (TZ-0078).

Enforces:
- Strict project boundary & symlink-escape checks.
- Strict offline model loading (`local_files_only=True`, zero runtime downloads).
- Strict separation of `telegram_sender` vs `audio_speaker` (`UNVERIFIED`).
- Exact 6-class coverage accounting:
  TRANSCRIBED, NO_SPEECH, DECODE_ERROR, MODEL_ERROR, LOW_CONFIDENCE, MISSING_FILE.
- Resumable per-file JSONL checkpoints with SHA-256 cache invalidation.
- Repetition/hallucination & confidence quality gating.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import sys
from collections import Counter
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

ALLOWED_STT_STATUSES = (
    "TRANSCRIBED",
    "NO_SPEECH",
    "NO_AUDIO_TRACK",
    "DECODE_ERROR",
    "MODEL_ERROR",
    "LOW_CONFIDENCE",
    "MISSING_FILE",
)

SENSITIVE_DIR_PARTS = {"tg_save", "tg_saves", "raw_exports", "private_staging"}
SUPPORTED_AUDIO_EXTENSIONS = {".ogg", ".oga", ".m4a", ".mp3", ".wav", ".flac", ".opus", ".mp4", ".webm", ".mov", ".mkv", ".avi"}


def compute_file_sha256(path: pathlib.Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def detect_repetition_hallucination(text: str, segments: List[Dict[str, Any]]) -> Tuple[bool, Optional[str]]:
    """Detect Whisper-style repetition loops in transcript text or segments."""
    cleaned = re.sub(r"\s+", " ", (text or "").strip().lower())
    if not cleaned:
        return False, None

    # 1. Consecutive identical segment texts (>= 4 times)
    seg_texts = [re.sub(r"\s+", " ", str(s.get("text", "")).strip().lower()) for s in segments if str(s.get("text", "")).strip()]
    if len(seg_texts) >= 4:
        run = 1
        for i in range(1, len(seg_texts)):
            if seg_texts[i] == seg_texts[i - 1]:
                run += 1
                if run >= 4:
                    return True, f"consecutive_identical_segments>={run}"
            else:
                run = 1

    # 2. Dominant repeated 3-gram or 4-gram in longer transcripts (>= 24 tokens)
    tokens = re.findall(r"[\w']+", cleaned)
    if len(tokens) >= 24:
        ngrams = [tuple(tokens[i : i + 3]) for i in range(len(tokens) - 2)]
        if ngrams:
            top_gram, top_count = Counter(ngrams).most_common(1)[0]
            if top_count >= 5 and (top_count * 3) / len(tokens) >= 0.45:
                return True, f"repeated_3gram_ratio:{' '.join(top_gram)}({top_count})"

    return False, None


@dataclass
class OfflineSttConfig:
    """Configuration for offline STT execution."""

    project_root: pathlib.Path
    model_dir: pathlib.Path
    model_id: str = "faster-whisper-small"
    device: str = "cpu"
    compute_type: str = "int8"
    min_avg_logprob: float = -1.5
    max_no_speech_prob: float = 0.85
    allow_explicit_user_export: bool = False


class OfflineSttRunner:
    """Offline STT runner with strict boundary, privacy, and coverage guarantees."""

    def __init__(
        self,
        config: OfflineSttConfig,
        transcribe_fn: Optional[Callable[[pathlib.Path], Dict[str, Any]]] = None,
    ) -> None:
        self.config = config
        self.project_root = pathlib.Path(config.project_root).resolve()
        self._transcribe_fn = transcribe_fn
        self._loaded_model: Any = None

    def verify_boundary_path(self, target: pathlib.Path, check_sensitive: bool = True) -> pathlib.Path:
        """Ensure path does not escape project_root via symlinks, junctions, or '..'."""
        raw_p = pathlib.Path(target)
        # Check every existing parent/leaf for reparse points or symlink escapes
        probe = raw_p
        while True:
            if probe.exists() or probe.is_symlink():
                if probe.is_symlink():
                    resolved_link = probe.resolve()
                    try:
                        resolved_link.relative_to(self.project_root)
                    except ValueError as exc:
                        raise PermissionError(
                            f"SYMLINK_ESCAPE_DENIED: '{raw_p}' resolves outside project root '{self.project_root}'."
                        ) from exc
            if probe.parent == probe:
                break
            probe = probe.parent

        resolved = raw_p.resolve()
        try:
            rel = resolved.relative_to(self.project_root)
        except ValueError as exc:
            raise PermissionError(
                f"BOUNDARY_VIOLATION: '{resolved}' is outside canonical project root '{self.project_root}'."
            ) from exc

        if check_sensitive:
            rel_parts = {part.lower() for part in rel.parts}
            if (rel_parts & SENSITIVE_DIR_PARTS) and not self.config.allow_explicit_user_export:
                raise PermissionError(
                    f"PROHIBITED_PRIVATE_ARCHIVE: Access to '{resolved}' requires explicit owner authorization."
                )
        return resolved

    def _validate_local_model_dir(self) -> pathlib.Path:
        model_p = self.verify_boundary_path(self.config.model_dir, check_sensitive=False)
        if not model_p.exists() or not model_p.is_dir():
            raise FileNotFoundError(f"MODEL_NOT_AVAILABLE: Local model directory not found: '{model_p}'")
        model_bin = model_p / "model.bin"
        config_json = model_p / "config.json"
        if not model_bin.is_file() or not config_json.is_file():
            raise FileNotFoundError(
                f"MODEL_NOT_AVAILABLE: Incomplete local CTranslate2 Whisper model in '{model_p}' (missing model.bin or config.json)."
            )
        return model_p

    def _get_model(self) -> Any:
        if self._loaded_model is not None:
            return self._loaded_model
        model_p = self._validate_local_model_dir()
        try:
            from faster_whisper import WhisperModel
        except ImportError as exc:
            raise RuntimeError(
                "MODEL_NOT_AVAILABLE: faster_whisper is not installed in this Python runtime."
            ) from exc

        # Strictly offline: local_files_only=True prevents any HuggingFace network request
        self._loaded_model = WhisperModel(
            str(model_p),
            device=self.config.device,
            compute_type=self.config.compute_type,
            local_files_only=True,
        )
        return self._loaded_model

    def _default_transcribe(self, audio_path: pathlib.Path) -> Dict[str, Any]:
        """Run faster-whisper + PyAV decoding strictly offline."""
        try:
            import av
            import numpy as np
        except ImportError as exc:
            raise RuntimeError("DECODE_ERROR: PyAV (av) or numpy is unavailable for audio decoding.") from exc

        # Decode and resample to 16kHz mono float32 via PyAV (avoids faster_whisper metadata_errors kwarg on av>=19)
        duration_sec = 0.0
        try:
            resampler = av.AudioResampler(format="fltp", layout="mono", rate=16000)
            chunks: List[np.ndarray] = []
            with av.open(str(audio_path), mode="r") as container:
                audio_streams = [s for s in container.streams if s.type == "audio"]
                if container.duration is not None:
                    duration_sec = float(container.duration) / 1_000_000.0
                if not audio_streams:
                    return {
                        "no_audio_track": True,
                        "duration_sec": round(duration_sec, 3),
                    }
                for frame in container.decode(audio=0):
                    for resampled in resampler.resample(frame):
                        chunks.append(resampled.to_ndarray()[0])
                for resampled in resampler.resample(None):
                    chunks.append(resampled.to_ndarray()[0])
            if not chunks:
                raise ValueError("Audio stream produced zero decodable frames.")
            audio_np = np.concatenate(chunks).astype(np.float32, copy=False)
            if duration_sec <= 0.0:
                duration_sec = len(audio_np) / 16000.0
        except Exception as exc:
            return {
                "decode_error": f"{type(exc).__name__}: {exc}",
                "duration_sec": duration_sec,
            }

        model = self._get_model()
        try:
            segments_iter, info = model.transcribe(
                audio_np,
                task="transcribe",
                language=None,
                vad_filter=True,
                condition_on_previous_text=False,
                beam_size=5,
            )
            segments: List[Dict[str, Any]] = []
            for seg in segments_iter:
                seg_text = str(getattr(seg, "text", "") or "").strip()
                segments.append(
                    {
                        "start": round(float(getattr(seg, "start", 0.0)), 3),
                        "end": round(float(getattr(seg, "end", 0.0)), 3),
                        "text": seg_text,
                        "avg_logprob": round(float(getattr(seg, "avg_logprob", 0.0)), 4),
                        "no_speech_prob": round(float(getattr(seg, "no_speech_prob", 0.0)), 4),
                    }
                )
            info_dur = float(getattr(info, "duration", 0.0) or duration_sec or 0.0)
            return {
                "segments": segments,
                "language": getattr(info, "language", None),
                "language_probability": round(float(getattr(info, "language_probability", 0.0) or 0.0), 4),
                "duration_sec": round(info_dur, 3),
            }
        except Exception as exc:
            return {
                "model_error": f"{type(exc).__name__}: {exc}",
                "duration_sec": duration_sec,
            }

    def transcribe_single_entry(
        self,
        entry: Dict[str, Any],
        input_root: pathlib.Path,
    ) -> Dict[str, Any]:
        """Transcribe a single AUDIO_ATTACHMENT_INVENTORY entry with full quality and policy metadata."""
        rel_path = str(entry.get("audio_rel_path") or entry.get("rel_path") or "").strip()
        telegram_sender = str(entry.get("author") or "UNKNOWN")
        message_id = entry.get("message_id")
        source_file = entry.get("source_file")
        timestamp_raw = entry.get("timestamp_raw") or ""

        base_record: Dict[str, Any] = {
            "source_file": source_file,
            "message_id": message_id,
            "timestamp_raw": timestamp_raw,
            "audio_rel_path": rel_path,
            "telegram_sender": telegram_sender,
            "audio_speaker": "UNVERIFIED",
            "speaker_note": "UNVERIFIED: Telegram sender may forward, play, or record another speaker.",
            "multiple_speakers_possible": False,
            "deception_signal": "unverified",
            "qa_status": "NOT_HUMAN_VERIFIED",
            "model_id": self.config.model_id,
        }

        if not rel_path:
            base_record.update(
                {
                    "status": "MISSING_FILE",
                    "error_detail": "Empty audio_rel_path in inventory entry.",
                    "audio_sha256": None,
                    "duration_sec": 0.0,
                    "language": None,
                    "transcript_text": "",
                    "segments": [],
                }
            )
            return base_record

        raw_audio_path = input_root / rel_path
        audio_path = self.verify_boundary_path(raw_audio_path, check_sensitive=True)

        if not audio_path.is_file():
            base_record.update(
                {
                    "status": "MISSING_FILE",
                    "error_detail": f"Audio file does not exist: '{rel_path}'",
                    "audio_sha256": None,
                    "duration_sec": 0.0,
                    "language": None,
                    "transcript_text": "",
                    "segments": [],
                }
            )
            return base_record

        file_size = audio_path.stat().st_size
        audio_sha256 = compute_file_sha256(audio_path)
        base_record["file_size_bytes"] = file_size
        base_record["audio_sha256"] = audio_sha256

        if file_size == 0:
            base_record.update(
                {
                    "status": "DECODE_ERROR",
                    "error_detail": "Zero-byte audio file.",
                    "duration_sec": 0.0,
                    "language": None,
                    "transcript_text": "",
                    "segments": [],
                }
            )
            return base_record

        if audio_path.suffix.lower() not in SUPPORTED_AUDIO_EXTENSIONS:
            base_record.update(
                {
                    "status": "DECODE_ERROR",
                    "error_detail": f"Unsupported audio extension: '{audio_path.suffix}'",
                    "duration_sec": 0.0,
                    "language": None,
                    "transcript_text": "",
                    "segments": [],
                }
            )
            return base_record

        fn = self._transcribe_fn or self._default_transcribe
        try:
            raw_res = fn(audio_path)
        except FileNotFoundError as exc:
            base_record.update(
                {
                    "status": "MODEL_ERROR",
                    "error_detail": str(exc),
                    "duration_sec": 0.0,
                    "language": None,
                    "transcript_text": "",
                    "segments": [],
                }
            )
            return base_record
        except Exception as exc:
            base_record.update(
                {
                    "status": "MODEL_ERROR",
                    "error_detail": f"{type(exc).__name__}: {exc}",
                    "duration_sec": 0.0,
                    "language": None,
                    "transcript_text": "",
                    "segments": [],
                }
            )
            return base_record

        duration_sec = float(raw_res.get("duration_sec", 0.0) or 0.0)
        if raw_res.get("no_audio_track"):
            base_record.update(
                {
                    "status": "NO_AUDIO_TRACK",
                    "error_detail": "Container has no audio stream.",
                    "duration_sec": duration_sec,
                    "language": None,
                    "transcript_text": "",
                    "segments": [],
                }
            )
            return base_record

        if raw_res.get("decode_error"):
            base_record.update(
                {
                    "status": "DECODE_ERROR",
                    "error_detail": str(raw_res["decode_error"]),
                    "duration_sec": duration_sec,
                    "language": None,
                    "transcript_text": "",
                    "segments": [],
                }
            )
            return base_record

        if raw_res.get("model_error"):
            base_record.update(
                {
                    "status": "MODEL_ERROR",
                    "error_detail": str(raw_res["model_error"]),
                    "duration_sec": duration_sec,
                    "language": None,
                    "transcript_text": "",
                    "segments": [],
                }
            )
            return base_record

        segments = list(raw_res.get("segments") or [])
        non_empty_segments = [s for s in segments if str(s.get("text", "")).strip()]
        transcript_text = " ".join(str(s["text"]).strip() for s in non_empty_segments).strip()

        if not non_empty_segments or not transcript_text:
            base_record.update(
                {
                    "status": "NO_SPEECH",
                    "error_detail": None,
                    "duration_sec": duration_sec,
                    "language": raw_res.get("language"),
                    "language_probability": raw_res.get("language_probability"),
                    "transcript_text": "",
                    "segments": [],
                }
            )
            return base_record

        avg_logprobs = [float(s.get("avg_logprob", 0.0)) for s in non_empty_segments]
        no_speech_probs = [float(s.get("no_speech_prob", 0.0)) for s in non_empty_segments]
        mean_logprob = sum(avg_logprobs) / len(avg_logprobs)
        mean_no_speech = sum(no_speech_probs) / len(no_speech_probs)

        repeated, rep_reason = detect_repetition_hallucination(transcript_text, non_empty_segments)
        low_conf_reasons: List[str] = []
        if mean_logprob < self.config.min_avg_logprob:
            low_conf_reasons.append(f"mean_avg_logprob={mean_logprob:.3f}<{self.config.min_avg_logprob}")
        if mean_no_speech > self.config.max_no_speech_prob:
            low_conf_reasons.append(f"mean_no_speech_prob={mean_no_speech:.3f}>{self.config.max_no_speech_prob}")
        if repeated and rep_reason:
            low_conf_reasons.append(rep_reason)

        # Heuristic: long intra-audio pause (>= 2.5s) between segments flags multiple_speakers_possible
        max_gap = 0.0
        for i in range(1, len(non_empty_segments)):
            gap = float(non_empty_segments[i].get("start", 0.0)) - float(non_empty_segments[i - 1].get("end", 0.0))
            if gap > max_gap:
                max_gap = gap
        if raw_res.get("multiple_speakers_possible") or max_gap >= 2.5:
            base_record["multiple_speakers_possible"] = True

        status = "LOW_CONFIDENCE" if low_conf_reasons else "TRANSCRIBED"
        base_record.update(
            {
                "status": status,
                "error_detail": "; ".join(low_conf_reasons) if low_conf_reasons else None,
                "duration_sec": duration_sec,
                "language": raw_res.get("language"),
                "language_probability": raw_res.get("language_probability"),
                "mean_avg_logprob": round(mean_logprob, 4),
                "mean_no_speech_prob": round(mean_no_speech, 4),
                "transcript_text": transcript_text,
                "segments": non_empty_segments,
            }
        )
        return base_record

    def run_inventory_batch(
        self,
        inventory_path: pathlib.Path,
        input_root: pathlib.Path,
        output_dir: pathlib.Path,
        force_retranscribe: bool = False,
        checkpoint_filename: str = "stt_transcripts.jsonl",
        coverage_filename: str = "STT_COVERAGE.json",
    ) -> Dict[str, Any]:
        """Run resumable offline STT across all entries in an audio/video attachment inventory."""
        inv_p = self.verify_boundary_path(inventory_path, check_sensitive=False)
        in_root = self.verify_boundary_path(input_root, check_sensitive=True)
        out_p = self.verify_boundary_path(output_dir, check_sensitive=False)
        out_p.mkdir(parents=True, exist_ok=True)

        raw_inv = json.loads(inv_p.read_text(encoding="utf-8"))
        entries: List[Dict[str, Any]] = (
            raw_inv if isinstance(raw_inv, list) else raw_inv.get("items", raw_inv.get("attachments", []))
        )

        # Fail fast with MODEL_NOT_AVAILABLE if using real backend without a local model
        if self._transcribe_fn is None:
            self._validate_local_model_dir()

        checkpoint_path = out_p / checkpoint_filename
        coverage_path = out_p / coverage_filename

        cached_by_rel: Dict[str, Dict[str, Any]] = {}
        if checkpoint_path.is_file() and not force_retranscribe:
            for line in checkpoint_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                rel = rec.get("audio_rel_path")
                if rel and rec.get("status") in {"TRANSCRIBED", "NO_SPEECH", "NO_AUDIO_TRACK", "LOW_CONFIDENCE"}:
                    cached_by_rel[rel] = rec

        results: List[Dict[str, Any]] = []
        resumed_count = 0

        # Rewrite checkpoint cleanly after processing so cache invalidations don't leave stale duplicates
        for idx, entry in enumerate(entries, start=1):
            rel = str(entry.get("audio_rel_path") or entry.get("rel_path") or "").strip()
            reused = False
            if rel and rel in cached_by_rel and not force_retranscribe:
                candidate_path = self.verify_boundary_path(in_root / rel, check_sensitive=True)
                if candidate_path.is_file():
                    current_sha = compute_file_sha256(candidate_path)
                    cached = cached_by_rel[rel]
                    if (
                        cached.get("audio_sha256") == current_sha
                        and cached.get("model_id") == self.config.model_id
                    ):
                        results.append(cached)
                        resumed_count += 1
                        reused = True

            if not reused:
                rec = self.transcribe_single_entry(entry, in_root)
                results.append(rec)
                # Append incrementally so an interrupted run preserves progress
                with checkpoint_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")

        # Write compacted canonical JSONL without duplicate stale rows
        with checkpoint_path.open("w", encoding="utf-8") as f:
            for rec in results:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

        counts = {s.lower(): 0 for s in ALLOWED_STT_STATUSES}
        lang_counts: Counter[str] = Counter()
        sender_counts: Counter[str] = Counter()
        total_duration_sec = 0.0

        for rec in results:
            st = rec.get("status", "MODEL_ERROR")
            if st.lower() in counts:
                counts[st.lower()] += 1
            if rec.get("language"):
                lang_counts[str(rec["language"])] += 1
            sender_counts[str(rec.get("telegram_sender") or "UNKNOWN")] += 1
            total_duration_sec += float(rec.get("duration_sec") or 0.0)

        total_input_files = len(entries)
        accounted_sum = sum(counts.values())
        coverage = {
            "contract_version": "1.0.0",
            "model_id": self.config.model_id,
            "offline_mode": True,
            "local_files_only": True,
            "total_input_files": total_input_files,
            "accounted_sum": accounted_sum,
            "conservation_ok": total_input_files == accounted_sum,
            "resumed_from_checkpoint": resumed_count,
            "transcribed": counts["transcribed"],
            "no_speech": counts["no_speech"],
            "no_audio_track": counts["no_audio_track"],
            "decode_error": counts["decode_error"],
            "model_error": counts["model_error"],
            "low_confidence": counts["low_confidence"],
            "missing_file": counts["missing_file"],
            "total_duration_sec": round(total_duration_sec, 2),
            "language_distribution": dict(lang_counts),
            "telegram_sender_distribution": dict(sender_counts),
            "speaker_attribution_policy": "telegram_sender != audio_speaker (all audio_speaker=UNVERIFIED)",
            "qa_status": "NOT_HUMAN_VERIFIED",
            "deception_signal": "unverified",
        }
        coverage_path.write_text(json.dumps(coverage, indent=2, ensure_ascii=False), encoding="utf-8")
        return coverage


def build_video_inventory(input_root: pathlib.Path, output_dir: pathlib.Path) -> List[Dict[str, Any]]:
    """FR-80-17: Build unique video inventory (excluding thumbnails and sticker*.webm) mapped to Telegram messages."""
    in_p = pathlib.Path(input_root).resolve()
    out_p = pathlib.Path(output_dir).resolve()
    out_p.mkdir(parents=True, exist_ok=True)

    # Load checkpoint_messages*.json to get authoritative message_id -> author/timestamp_raw
    msg_meta: Dict[str, Dict[str, Any]] = {}
    pages = sorted(
        out_p.glob("checkpoint_messages*.json"),
        key=lambda p: (0 if p.stem == "checkpoint_messages" else int(re.search(r"(\d+)$", p.stem).group(1))),
    )
    for cp in pages:
        for r in json.loads(cp.read_text(encoding="utf-8")):
            msg_meta[str(r["message_id"])] = r

    # Map video href in HTML -> message id
    href_to_msg: Dict[str, Tuple[str, str]] = {}
    html_files = sorted(
        in_p.glob("messages*.html"),
        key=lambda p: (0 if p.stem == "messages" else int(re.search(r"(\d+)$", p.stem).group(1))),
    )
    msg_div_rx = re.compile(r'<div class="message [^"]*" id="message([^"]+)"')
    vid_href_rx = re.compile(r'href="((?:round_video_messages|video_files)/[^"]+\.(?:mp4|webm|mov|mkv|avi))"', re.I)
    for hf in html_files:
        cur_mid = None
        for line in hf.read_text(encoding="utf-8", errors="ignore").splitlines():
            m_div = msg_div_rx.search(line)
            if m_div:
                cur_mid = m_div.group(1)
            for m_href in vid_href_rx.finditer(line):
                rel = m_href.group(1)
                if rel not in href_to_msg and cur_mid:
                    href_to_msg[rel] = (hf.name, cur_mid)

    inventory: List[Dict[str, Any]] = []
    idx = 0
    for sub in ("round_video_messages", "video_files"):
        sub_dir = in_p / sub
        if not sub_dir.is_dir():
            continue
        for f in sorted(sub_dir.rglob("*")):
            if not f.is_file():
                continue
            ext = f.suffix.lower()
            if ext not in {".mp4", ".webm", ".mov", ".mkv", ".avi"}:
                continue
            if f.name.lower().startswith("sticker"):
                continue  # FR-80-17: exclude animated stickers
            idx += 1
            rel = f.relative_to(in_p).as_posix()
            hf_name, mid = href_to_msg.get(rel, ("UNKNOWN", f"unlinked_{idx}"))
            meta = msg_meta.get(str(mid), {})
            inventory.append({
                "video_id": f"vid_{idx:03d}",
                "source_file": meta.get("source_file", hf_name),
                "message_id": meta.get("message_id", mid),
                "author": meta.get("author", "UNKNOWN"),
                "timestamp_raw": meta.get("timestamp_raw", ""),
                "audio_rel_path": rel,
                "container_format": ext.lstrip("."),
                "category": sub,
            })

    (out_p / "VIDEO_ATTACHMENT_INVENTORY.json").write_text(
        json.dumps(inventory, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return inventory


def render_video_transcripts_md(output_dir: pathlib.Path) -> None:
    """FR-80-19: Render VIDEO_SPEECH_TRANSCRIPTS.md from video_stt_transcripts.jsonl."""
    out_p = pathlib.Path(output_dir).resolve()
    jsonl_p = out_p / "video_stt_transcripts.jsonl"
    cov_p = out_p / "VIDEO_STT_COVERAGE.json"
    rows = [json.loads(l) for l in jsonl_p.read_text(encoding="utf-8").splitlines() if l.strip()] if jsonl_p.is_file() else []
    cov = json.loads(cov_p.read_text(encoding="utf-8")) if cov_p.is_file() else {}

    lines = [
        "# VIDEO_SPEECH_TRANSCRIPTS — Офлайн-транскрибация звуковых дорожек видеокорпуса",
        "",
        f"**Всего уникальных видеофайлов:** `{cov.get('total_input_files', len(rows))}` (`conservation_ok={cov.get('conservation_ok')}`)",
        f"**Статусы:** `TRANSCRIBED`={cov.get('transcribed', 0)}, `NO_SPEECH`={cov.get('no_speech', 0)}, "
        f"`NO_AUDIO_TRACK`={cov.get('no_audio_track', 0)}, `LOW_CONFIDENCE`={cov.get('low_confidence', 0)}, "
        f"`DECODE_ERROR`={cov.get('decode_error', 0)}, `MODEL_ERROR`={cov.get('model_error', 0)}, `MISSING_FILE`={cov.get('missing_file', 0)}",
        "**Ограничение атрибуции (`FR-80-18`):** подтверждение `Pixel` для голосовых сообщений **не распространяется** на видео (`audio_speaker: UNVERIFIED`, `transcript_quality_status: AUTOMATED_NOT_HUMAN_VERIFIED`).",
        "",
        "---",
        "",
    ]
    for idx, r in enumerate(rows, start=1):
        segs = r.get("segments") or []
        seg_str = "; ".join(f"[{s.get('start', 0.0):.2f}–{s.get('end', 0.0):.2f}s]" for s in segs[:10])
        if len(segs) > 10:
            seg_str += f" (+{len(segs) - 10} segments)"
        tx = str(r.get("transcript_text") or "").strip()
        ev_id = f"vid_{r.get('message_id')}_{(r.get('audio_sha256') or '')[:10]}"
        lines.extend([
            f"### Video {idx:03d}",
            f"- **Message ID:** `{r.get('message_id')}` (`{r.get('source_file')}`) | **Date:** `{r.get('timestamp_raw')}`",
            f"- **File:** `{r.get('audio_rel_path')}` | **Sender:** `{r.get('telegram_sender')}` | **Speaker:** `UNVERIFIED`",
            f"- **Duration:** `{r.get('duration_sec')}s` | **Language:** `{r.get('language')}` | **Status:** `{r.get('status')}` | **QA:** `AUTOMATED_NOT_HUMAN_VERIFIED`",
            f"- **Segments:** {seg_str or 'NONE'} | **Evidence:** `{ev_id}`",
            "",
            f"> {tx}" if tx else f"> [{r.get('status')}: {r.get('error_detail') or 'no speech detected'}]",
            "",
        ])
    (out_p / "VIDEO_SPEECH_TRANSCRIPTS.md").write_text("\n".join(lines), encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run strictly offline STT batch over audio or video inventory")
    parser.add_argument("--project-root", required=True)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--input-root", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--model-dir", required=True)
    parser.add_argument("--model-id", default="faster-whisper-small")
    parser.add_argument("--mode", default="audio", choices=["audio", "video"])
    parser.add_argument("--allow-explicit-user-export", action="store_true")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)

    cfg = OfflineSttConfig(
        project_root=pathlib.Path(args.project_root),
        model_dir=pathlib.Path(args.model_dir),
        model_id=args.model_id,
        allow_explicit_user_export=args.allow_explicit_user_export,
    )
    runner = OfflineSttRunner(cfg)
    if args.mode == "video":
        coverage = runner.run_inventory_batch(
            inventory_path=pathlib.Path(args.inventory),
            input_root=pathlib.Path(args.input_root),
            output_dir=pathlib.Path(args.output_dir),
            force_retranscribe=args.force,
            checkpoint_filename="video_stt_transcripts.jsonl",
            coverage_filename="VIDEO_STT_COVERAGE.json",
        )
        render_video_transcripts_md(pathlib.Path(args.output_dir))
    else:
        coverage = runner.run_inventory_batch(
            inventory_path=pathlib.Path(args.inventory),
            input_root=pathlib.Path(args.input_root),
            output_dir=pathlib.Path(args.output_dir),
            force_retranscribe=args.force,
        )
    print(json.dumps(coverage, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
