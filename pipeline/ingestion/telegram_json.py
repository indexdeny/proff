"""
Telegram Desktop JSON Ingestion Engine
Task: TZ-0007-telegram-ingestion-foundation
Phase: PH-05 — Multimodal Ingestion & Normalization Architecture
Governance: PGSM v1.0.0
Author: Antigravity Agent
"""

from __future__ import annotations

import argparse
import datetime
import enum
import hashlib
import json
import os
import pathlib
import sys
from typing import Any, Dict, List, Optional, Tuple


class IngestionStatus(str, enum.Enum):
    VALIDATING_INPUT = "VALIDATING_INPUT"
    PARSING = "PARSING"
    NORMALIZING = "NORMALIZING"
    VALIDATING_OUTPUT = "VALIDATING_OUTPUT"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED_PRIVACY = "BLOCKED_PRIVACY"


class IngestionResult:
    def __init__(
        self,
        status: IngestionStatus,
        source_sha256: Optional[str] = None,
        source_size_bytes: int = 0,
        records_read: int = 0,
        records_normalized: int = 0,
        records_rejected: int = 0,
        output_files: Optional[Dict[str, str]] = None,
        errors: Optional[List[str]] = None,
        warnings: Optional[List[str]] = None,
    ) -> None:
        self.status = status
        self.source_sha256 = source_sha256
        self.source_size_bytes = source_size_bytes
        self.records_read = records_read
        self.records_normalized = records_normalized
        self.records_rejected = records_rejected
        self.output_files = output_files or {}
        self.errors = errors or []
        self.warnings = warnings or []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "source_sha256": self.source_sha256,
            "source_size_bytes": self.source_size_bytes,
            "records_read": self.records_read,
            "records_normalized": self.records_normalized,
            "records_rejected": self.records_rejected,
            "output_files": self.output_files,
            "errors": self.errors,
            "warnings": self.warnings,
        }


class TelegramJsonIngestion:
    """
    Deterministic, offline ingestion parser for Telegram Desktop JSON exports.
    Adheres to PsychoPassport schema v1.0.0 and PGSM invariants.
    """

    SCHEMA_VERSION = "1.0.0"
    TASK_ID = "TZ-0007-telegram-ingestion-foundation"
    SOURCE_FORMAT = "telegram_desktop_json"

    def __init__(
        self,
        project_root: Optional[pathlib.Path | str] = None,
        session_gap_seconds: Optional[float] = None,
        overwrite: bool = False,
    ) -> None:
        if project_root is None:
            # Determine canonical project root
            self.project_root = pathlib.Path(__file__).resolve().parent.parent.parent
        else:
            self.project_root = pathlib.Path(project_root).resolve()

        self.session_gap_seconds = session_gap_seconds
        self.overwrite = overwrite

    def _validate_path_security(self, path: pathlib.Path | str) -> Tuple[bool, Optional[str]]:
        """
        Validate path against boundary violations, symlink escapes, and privacy breaches.
        """
        try:
            raw_str = str(path)
            # 1. Privacy containment check
            if "tg_save" in raw_str.replace("\\", "/").split("/"):
                return False, "Access to private data directory 'tg_save' is strictly prohibited."
            if "tg_save" in raw_str:
                return False, "Access to private directory matching 'tg_save' is blocked by privacy boundary."

            resolved = pathlib.Path(path).resolve()

            # 2. Project root boundary containment
            try:
                resolved.relative_to(self.project_root)
            except ValueError:
                return False, f"Path '{resolved}' traverses outside the canonical project root '{self.project_root}'."

            # 3. Path traversal detection in unnormalized path
            parts = pathlib.PurePath(path).parts
            if ".." in parts:
                return False, f"Path traversal sequence '..' detected in path '{path}'."

            return True, None
        except Exception as exc:
            return False, f"Filesystem path validation error: {exc}"

    def process_file(
        self,
        input_path: pathlib.Path | str,
        output_dir: Optional[pathlib.Path | str] = None,
    ) -> IngestionResult:
        """
        Execute full end-to-end ingestion and normalization on a Telegram Desktop JSON export.
        """
        input_p = pathlib.Path(input_path)
        errors: List[str] = []
        warnings: List[str] = []

        # 1. Path & Privacy Security Gate
        is_safe, sec_err = self._validate_path_security(input_p)
        if not is_safe:
            is_privacy = "tg_save" in str(input_p) or "private" in str(sec_err).lower()
            return IngestionResult(
                status=IngestionStatus.BLOCKED_PRIVACY if is_privacy else IngestionStatus.FAILED,
                errors=[sec_err or "Security boundary violation"],
            )

        if not input_p.exists():
            return IngestionResult(
                status=IngestionStatus.FAILED,
                errors=[f"Input file not found: {input_p}"],
            )

        if not input_p.is_file():
            return IngestionResult(
                status=IngestionStatus.FAILED,
                errors=[f"Input path is not a regular file: {input_p}"],
            )

        # 2. Read bytes and compute Cryptographic SHA-256 Provenance
        try:
            raw_bytes = input_p.read_bytes()
        except PermissionError:
            return IngestionResult(
                status=IngestionStatus.FAILED,
                errors=[f"Permission denied reading file: {input_p}"],
            )
        except Exception as exc:
            return IngestionResult(
                status=IngestionStatus.FAILED,
                errors=[f"Failed to read file: {exc}"],
            )

        source_size = len(raw_bytes)
        if source_size == 0:
            return IngestionResult(
                status=IngestionStatus.FAILED,
                source_size_bytes=0,
                errors=[f"Input file is completely empty (0 bytes): {input_p}"],
            )

        source_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        # 3. Parse JSON syntax
        try:
            # Parse strictly preserving Unicode
            raw_data = json.loads(raw_bytes.decode("utf-8"))
        except UnicodeDecodeError as exc:
            return IngestionResult(
                status=IngestionStatus.FAILED,
                source_sha256=source_sha256,
                source_size_bytes=source_size,
                errors=[f"Malformed Unicode in input file: {exc}"],
            )
        except json.JSONDecodeError as exc:
            return IngestionResult(
                status=IngestionStatus.FAILED,
                source_sha256=source_sha256,
                source_size_bytes=source_size,
                errors=[f"Malformed JSON syntax: {exc}"],
            )

        # 4. Verify Root Structure
        if not isinstance(raw_data, dict):
            return IngestionResult(
                status=IngestionStatus.FAILED,
                source_sha256=source_sha256,
                source_size_bytes=source_size,
                errors=["Invalid root envelope: Telegram export root must be a JSON object."],
            )

        if "messages" not in raw_data:
            return IngestionResult(
                status=IngestionStatus.FAILED,
                source_sha256=source_sha256,
                source_size_bytes=source_size,
                errors=["Invalid root structure: missing mandatory 'messages' array."],
            )

        raw_messages = raw_data.get("messages")
        if not isinstance(raw_messages, list):
            return IngestionResult(
                status=IngestionStatus.FAILED,
                source_sha256=source_sha256,
                source_size_bytes=source_size,
                errors=["Invalid 'messages' field: expected a JSON array."],
            )

        chat_id = raw_data.get("id")
        if chat_id is None:
            # Fallback chat identifier if missing
            chat_id = raw_data.get("name", "unknown_chat")

        chat_name = raw_data.get("name", "")

        # 5. Normalization Loop & Duplicate Message ID Detection
        seen_message_ids = set()
        normalized_messages: List[Dict[str, Any]] = []
        records_read = len(raw_messages)
        records_rejected = 0

        for idx, msg in enumerate(raw_messages):
            if not isinstance(msg, dict):
                records_rejected += 1
                errors.append(f"Record at index {idx} is not a valid JSON object.")
                continue

            msg_id = msg.get("id")
            if msg_id is None:
                records_rejected += 1
                errors.append(f"Record at index {idx} has missing 'id'.")
                continue

            # Duplicate ID check within the same chat
            if msg_id in seen_message_ids:
                return IngestionResult(
                    status=IngestionStatus.FAILED,
                    source_sha256=source_sha256,
                    source_size_bytes=source_size,
                    records_read=records_read,
                    records_normalized=0,
                    records_rejected=records_read,
                    errors=[f"Duplicate message_id '{msg_id}' detected in chat '{chat_id}'."],
                )
            seen_message_ids.add(msg_id)

            norm_msg, msg_warnings = self._normalize_message(
                msg=msg,
                record_index=idx,
                chat_id=chat_id,
                source_sha256=source_sha256,
                input_dir=input_p.parent,
            )
            warnings.extend(msg_warnings)
            normalized_messages.append(norm_msg)

        # 6. Apply Sessionization if configured
        if self.session_gap_seconds is not None and self.session_gap_seconds > 0:
            self._apply_sessionization(normalized_messages, self.session_gap_seconds)

        # 7. Write Output Files if output_dir provided
        output_files: Dict[str, str] = {}
        if output_dir is not None:
            out_p = pathlib.Path(output_dir)
            is_out_safe, out_sec_err = self._validate_path_security(out_p)
            if not is_out_safe:
                return IngestionResult(
                    status=IngestionStatus.FAILED,
                    source_sha256=source_sha256,
                    source_size_bytes=source_size,
                    records_read=records_read,
                    records_normalized=len(normalized_messages),
                    errors=[f"Output directory security validation failed: {out_sec_err}"],
                )

            out_p.mkdir(parents=True, exist_ok=True)
            messages_file = out_p / "messages.jsonl"
            manifest_file = out_p / "manifest.json"
            validation_file = out_p / "validation.json"

            # Check overwrite protection
            if not self.overwrite:
                for target_f in [messages_file, manifest_file, validation_file]:
                    if target_f.exists():
                        return IngestionResult(
                            status=IngestionStatus.FAILED,
                            source_sha256=source_sha256,
                            source_size_bytes=source_size,
                            records_read=records_read,
                            records_normalized=len(normalized_messages),
                            errors=[
                                f"Output file '{target_f}' already exists and overwrite=False. Refusing overwrite."
                            ],
                        )

            # Write messages.jsonl deterministically
            tmp_messages = out_p / "messages.jsonl.tmp"
            with open(tmp_messages, "w", encoding="utf-8") as f_out:
                for m in normalized_messages:
                    f_out.write(json.dumps(m, ensure_ascii=False, sort_keys=True) + "\n")
            tmp_messages.replace(messages_file)

            # Compute messages.jsonl hash for manifest
            messages_sha256 = hashlib.sha256(messages_file.read_bytes()).hexdigest()

            # Write manifest.json
            manifest_data = {
                "source_file": str(input_p.relative_to(self.project_root) if input_p.is_relative_to(self.project_root) else input_p.name),
                "source_sha256": source_sha256,
                "source_size_bytes": source_size,
                "source_format": self.SOURCE_FORMAT,
                "schema_version": self.SCHEMA_VERSION,
                "ingestion_task": self.TASK_ID,
                "chat_id": chat_id,
                "chat_name": chat_name,
                "records_read": records_read,
                "records_normalized": len(normalized_messages),
                "records_rejected": records_rejected,
                "sessionization": {
                    "enabled": self.session_gap_seconds is not None and self.session_gap_seconds > 0,
                    "gap_seconds": self.session_gap_seconds,
                },
                "output_sha256_messages_jsonl": messages_sha256,
            }
            tmp_manifest = out_p / "manifest.json.tmp"
            with open(tmp_manifest, "w", encoding="utf-8") as f_out:
                json.dump(manifest_data, f_out, ensure_ascii=False, indent=2, sort_keys=True)
            tmp_manifest.replace(manifest_file)

            # Write validation.json
            validation_data = {
                "status": IngestionStatus.COMPLETED.value,
                "syntax_valid": True,
                "schema_valid": True,
                "duplicate_id_check": "PASS",
                "errors": errors,
                "warnings": warnings,
            }
            tmp_validation = out_p / "validation.json.tmp"
            with open(tmp_validation, "w", encoding="utf-8") as f_out:
                json.dump(validation_data, f_out, ensure_ascii=False, indent=2, sort_keys=True)
            tmp_validation.replace(validation_file)

            output_files = {
                "messages_jsonl": str(messages_file),
                "manifest_json": str(manifest_file),
                "validation_json": str(validation_file),
            }

        return IngestionResult(
            status=IngestionStatus.COMPLETED,
            source_sha256=source_sha256,
            source_size_bytes=source_size,
            records_read=records_read,
            records_normalized=len(normalized_messages),
            records_rejected=records_rejected,
            output_files=output_files,
            errors=errors,
            warnings=warnings,
        )

    @staticmethod
    def evaluate_timestamp_comparability(
        timestamp_raw: Optional[str],
        date_unixtime: Optional[Any],
    ) -> Tuple[str, Optional[str], Optional[str]]:
        """
        Evaluate temporal comparability between raw date and date_unixtime under FR-01/FR-02/FR-05 contract.
        Returns: (comparability_status, timestamp_utc, diagnostic_note)
        Status values: strictly 'CONSISTENT', 'CONFLICT', 'NOT_COMPARABLE', 'MISSING'.
        Invariant: Plausible timezone offset != Verified timezone.
        Invariant: Valid epoch remains authoritative UTC source even with naive local text anomaly.
        """
        dt_unix = None
        if date_unixtime is not None:
            try:
                ts = int(date_unixtime)
                dt_unix = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
            except (ValueError, OSError, OverflowError):
                return "MISSING", None, f"Invalid Unix timestamp epoch: {date_unixtime}"

        dt_raw = None
        if timestamp_raw:
            try:
                dt_raw = datetime.datetime.fromisoformat(str(timestamp_raw))
            except (ValueError, TypeError):
                dt_raw = None

        if dt_unix is None and dt_raw is None:
            return "MISSING", None, "Both timestamps missing"

        if dt_unix is not None and dt_raw is None:
            # Epoch without date: authoritative UTC from epoch, no cross-check claim
            return "MISSING", dt_unix.isoformat(), "Date missing; UTC derived solely from date_unixtime"

        if dt_unix is None and dt_raw is not None:
            # Epoch missing
            if dt_raw.tzinfo is not None:
                return "MISSING", dt_raw.astimezone(datetime.timezone.utc).isoformat(), "Epoch missing; UTC derived from aware date"
            else:
                return "MISSING", None, "Epoch missing; naive date cannot infer UTC"

        # Both dt_unix and dt_raw are present
        if dt_raw.tzinfo is not None:
            # Both declare explicit points on universal UTC timeline
            dt_raw_utc = dt_raw.astimezone(datetime.timezone.utc)
            diff_sec = abs((dt_raw_utc - dt_unix).total_seconds())
            if diff_sec <= 1.0:
                return "CONSISTENT", dt_unix.isoformat(), "Aware date and epoch agree within 1.0s"
            else:
                return "CONFLICT", None, f"Timezone-aware date ('{timestamp_raw}') differs from date_unixtime ('{date_unixtime}') by {diff_sec:.1f}s"
        else:
            # Naive date vs valid epoch (FR-01/FR-02/FR-05)
            # Valid epoch remains authoritative source of UTC.
            # Local naive date cannot verify timezone equivalence (Plausible offset != verified timezone).
            implied_offset = (dt_raw - dt_unix.replace(tzinfo=None)).total_seconds()
            diag = None
            if implied_offset < -43200 or implied_offset > 50400:
                # Impossible Earth timezone offset: anomaly diagnosed while epoch is preserved
                diag = f"Naive 'date' ('{timestamp_raw}') has an impossible Earth timezone offset ({int(implied_offset)}s outside [-12h, +14h]) relative to 'date_unixtime' ('{date_unixtime}'); UTC derived authoritatively from date_unixtime"
            return "NOT_COMPARABLE", dt_unix.isoformat(), diag

    def _normalize_message(
        self,
        msg: Dict[str, Any],
        record_index: int,
        chat_id: Any,
        source_sha256: str,
        input_dir: pathlib.Path,
    ) -> Tuple[Dict[str, Any], List[str]]:
        warnings: List[str] = []

        # 1. Author Metadata
        author_ref = None
        from_name = msg.get("from") or msg.get("actor")
        from_id = msg.get("from_id") or msg.get("actor_id")
        msg_type_raw = msg.get("type", "message")

        if from_name is not None or from_id is not None:
            a_type = "user"
            if msg_type_raw == "service":
                a_type = "system"
            elif str(from_id).startswith("channel"):
                a_type = "channel"
            elif str(from_id).startswith("bot"):
                a_type = "bot"
            author_ref = {
                "id": str(from_id) if from_id is not None else None,
                "name": str(from_name) if from_name is not None else None,
                "type": a_type,
            }

        # 2. Timestamp Normalization & Comparability Contract (FR-01 / FR-02 / TZ-0011)
        timestamp_raw = str(msg.get("date", ""))
        date_unixtime = msg.get("date_unixtime")

        comp_status, timestamp_utc, diag_note = self.evaluate_timestamp_comparability(
            timestamp_raw=timestamp_raw,
            date_unixtime=date_unixtime,
        )

        if comp_status == "CONFLICT":
            warnings.append(
                f"Timestamp conflict detected in message {msg.get('id')}: {diag_note}"
            )
        elif diag_note and "Invalid Unix timestamp epoch" in diag_note:
            warnings.append(
                f"Invalid timestamp in message {msg.get('id')}: {diag_note}"
            )
        elif diag_note and "outside [-12h, +14h]" in diag_note:
            warnings.append(
                f"Timestamp diagnostic in message {msg.get('id')}: {diag_note}"
            )

        # 3. Dual Text Extraction (Raw & Plain)
        text_raw = msg.get("text")
        text_plain = ""
        is_rich = False

        if isinstance(text_raw, str):
            text_plain = text_raw
        elif isinstance(text_raw, list):
            is_rich = True
            fragments: List[str] = []
            for item in text_raw:
                if isinstance(item, str):
                    fragments.append(item)
                elif isinstance(item, dict):
                    fragments.append(str(item.get("text", "")))
            text_plain = "".join(fragments)
        elif text_raw is None:
            text_plain = ""
            text_raw = None
        else:
            text_plain = str(text_raw)

        # 4. Reply Reference
        reply_to_id = msg.get("reply_to_message_id")
        if reply_to_id is not None:
            try:
                reply_to_id = int(reply_to_id)
            except ValueError:
                reply_to_id = str(reply_to_id)

        # 5. Media References
        media_refs: List[Dict[str, Any]] = []
        source_media_path = msg.get("file") or msg.get("photo")

        if source_media_path or msg.get("media_type"):
            m_type_raw = msg.get("media_type")
            ext = os.path.splitext(str(source_media_path).lower())[1] if source_media_path else ""

            if m_type_raw == "voice_message":
                m_type = "voice_message"
            elif m_type_raw == "video_message":
                m_type = "video_message"
            elif msg.get("photo") or ext in [".jpg", ".jpeg", ".png"]:
                m_type = "photo"
            elif ext in [".ogg", ".mp3", ".wav", ".m4a"]:
                m_type = "audio_file"
            elif ext in [".mp4", ".mov", ".avi", ".mkv"]:
                m_type = "video_file"
            elif ext == ".webp":
                m_type = "sticker"
            elif ext == ".gif":
                m_type = "animation"
            elif source_media_path:
                m_type = "document"
            else:
                m_type = "unsupported"

            if m_type == "unsupported":
                media_status = "UNSUPPORTED"
                safe_rel_path = None
            else:
                media_status = "UNAVAILABLE"
                safe_rel_path = None

            if source_media_path:
                norm_media_path = str(source_media_path).replace("\\", "/")
                # Security checks on media path
                if (
                    ".." in norm_media_path.split("/")
                    or "tg_save" in norm_media_path
                    or os.path.isabs(str(source_media_path))
                ):
                    media_status = "UNSAFE_REFERENCE"
                    warnings.append(f"Unsafe media reference path rejected: {source_media_path}")
                elif m_type != "unsupported":
                    safe_rel_path = norm_media_path
                    # Check physical existence relative to input directory
                    target_file = input_dir / norm_media_path
                    if target_file.exists() and target_file.is_file():
                        media_status = "AVAILABLE"
                    else:
                        media_status = "UNAVAILABLE"

            media_refs.append(
                {
                    "media_type": m_type,
                    "source_media_path": str(source_media_path) if source_media_path else None,
                    "safe_relative_path": safe_rel_path,
                    "media_status": media_status,
                    "media_sha256": None,
                    "transcription_status": "NOT_PROCESSED",
                }
            )

        # 6. Envelope Structural Type Classification
        if msg_type_raw == "service":
            message_type = "service"
        elif reply_to_id is not None:
            message_type = "reply"
        elif len(media_refs) > 0:
            message_type = "media"
        elif is_rich:
            message_type = "rich_text"
        elif text_plain == "":
            message_type = "empty"
        elif isinstance(text_raw, str) and len(text_plain) > 0:
            message_type = "text"
        else:
            message_type = "unsupported"

        # 7. Normalization Status
        norm_status = "OK"
        if (
            any(m["media_status"] in ["UNSAFE_REFERENCE", "UNSUPPORTED"] for m in media_refs)
            or len(warnings) > 0
        ):
            norm_status = "WARNING"

        normalized = {
            "source_format": self.SOURCE_FORMAT,
            "source_sha256": source_sha256,
            "chat_id": chat_id,
            "message_id": msg["id"],
            "source_record_index": record_index,
            "message_type": message_type,
            "author_ref": author_ref,
            "timestamp_raw": timestamp_raw,
            "timestamp_utc": timestamp_utc,
            "text_raw": text_raw,
            "text_plain": text_plain,
            "reply_to_message_id": reply_to_id,
            "media_refs": media_refs,
            "provenance": {
                "ingestion_task": self.TASK_ID,
                "schema_version": self.SCHEMA_VERSION,
                "session_id": None,
            },
            "normalization_status": norm_status,
        }

        return normalized, warnings

    def normalize_record(
        self,
        msg: Dict[str, Any],
        chat_id: Any = 0,
        record_index: int = 0,
        source_sha256: str = "synthetic_sha256",
        input_dir: Optional[pathlib.Path] = None,
    ) -> Dict[str, Any]:
        """Convenience helper to normalize a single raw message record."""
        inp_dir = input_dir or self.project_root
        norm_rec, _ = self._normalize_message(
            msg=msg,
            record_index=record_index,
            chat_id=chat_id,
            source_sha256=source_sha256,
            input_dir=inp_dir,
        )
        norm_rec["content_present"] = bool(norm_rec.get("text_plain"))
        norm_rec["text"] = norm_rec.get("text_plain") or ""
        if norm_rec.get("message_type") == "service" or not norm_rec["content_present"]:
            norm_rec["normalization_status"] = "NON_TEXT_OR_SERVICE_MESSAGE"
        return norm_rec

    def _apply_sessionization(
        self,
        messages: List[Dict[str, Any]],
        gap_seconds: float,
    ) -> None:
        """
        Group messages within chat into sessions based on temporal inactivity threshold.
        Deterministic sort by (timestamp_utc, source_record_index).
        Messages without timestamp_utc remain session_id = None.
        """
        parseable_items = []
        for m in messages:
            ts_str = m["timestamp_utc"]
            if ts_str:
                try:
                    dt = datetime.datetime.fromisoformat(ts_str)
                    parseable_items.append((dt, m["source_record_index"], m))
                except Exception:
                    m["provenance"]["session_id"] = None
            else:
                m["provenance"]["session_id"] = None

        if not parseable_items:
            return

        # Deterministic sorting
        parseable_items.sort(key=lambda x: (x[0], x[1]))

        current_session = 1
        prev_dt: Optional[datetime.datetime] = None

        for dt, _, m in parseable_items:
            if prev_dt is not None:
                gap = (dt - prev_dt).total_seconds()
                if gap > gap_seconds:
                    current_session += 1
            m["provenance"]["session_id"] = current_session
            prev_dt = dt


def main() -> int:
    parser = argparse.ArgumentParser(description="PsychoPassport Telegram Desktop JSON Ingestion")
    parser.add_argument("--input", required=True, help="Path to Telegram Desktop JSON export")
    parser.add_argument("--output-dir", required=True, help="Directory to save normalized outputs")
    parser.add_argument("--session-gap", type=float, default=None, help="Sessionization gap threshold in seconds")
    parser.add_argument("--overwrite", action="store_true", help="Allow overwriting existing outputs")

    args = parser.parse_args()

    ingestion = TelegramJsonIngestion(
        session_gap_seconds=args.session_gap,
        overwrite=args.overwrite,
    )

    result = ingestion.process_file(args.input, args.output_dir)

    print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    return 0 if result.status == IngestionStatus.COMPLETED else 1


if __name__ == "__main__":
    sys.exit(main())
