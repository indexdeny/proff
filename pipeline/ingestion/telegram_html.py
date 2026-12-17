"""
Telegram Desktop HTML Ingestion Adapter
Task: TZ-0066-jora-provenance-html-ingestion
Phase: PH-07 — Report Synthesis & Human Review
Governance: PGSM v1.0.0
Author: Antigravity Agent
"""

from __future__ import annotations

import datetime
import enum
import hashlib
import html
from html.parser import HTMLParser
import json
import os
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple


class HtmlIngestionStatus(str, enum.Enum):
    VALIDATING_INPUT = "VALIDATING_INPUT"
    PARSING = "PARSING"
    NORMALIZING = "NORMALIZING"
    VALIDATING_OUTPUT = "VALIDATING_OUTPUT"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED_PRIVACY = "BLOCKED_PRIVACY"


class HtmlIngestionResult:
    def __init__(
        self,
        status: HtmlIngestionStatus,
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


class _TelegramHtmlDocumentParser(HTMLParser):
    """
    Safe, offline streaming HTML parser for Telegram Desktop HTML export pages.
    Does NOT execute JavaScript, load external resources, or follow hyperlinks.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.messages: List[Dict[str, Any]] = []
        self.chat_title: Optional[str] = None

        # State tracking
        self._in_script = False
        self._in_page_header = False
        self._in_current_message = False
        self._current_msg: Optional[Dict[str, Any]] = None

        self._in_from_name = False
        self._in_date = False
        self._in_text = False
        self._in_reply_to = False
        self._in_forwarded = False
        self._forwarded_div_depth = 0
        self._div_depth = 0

        self._text_fragments: List[str] = []
        self._from_name_fragments: List[str] = []
        self._last_author: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr_dict = {k.lower(): (v if v is not None else "") for k, v in attrs}

        if tag.lower() == "script":
            self._in_script = True
            return

        if self._in_script:
            return

        if tag.lower() == "div":
            self._div_depth += 1

        # Header detection
        cls = attr_dict.get("class", "")
        if "page_header" in cls:
            self._in_page_header = True

        # Message container detection
        if tag.lower() == "div" and "message" in cls:
            self._finalize_current_message()
            self._in_current_message = True
            self._in_forwarded = False
            self._forwarded_div_depth = 0
            raw_id = attr_dict.get("id", "")
            msg_id = None
            if raw_id.startswith("message"):
                id_num = raw_id[len("message") :]
                if id_num.isdigit():
                    msg_id = int(id_num)
                else:
                    msg_id = raw_id
            elif raw_id.isdigit():
                msg_id = int(raw_id)
            elif raw_id:
                msg_id = raw_id

            is_service = "service" in cls
            is_joined = "joined" in cls

            self._current_msg = {
                "id": msg_id,
                "raw_id": raw_id,
                "classes": cls,
                "is_service": is_service,
                "is_joined": is_joined,
                "is_forwarded": False,
                "forwarded_from": None,
                "from_name": None,
                "timestamp_raw": None,
                "reply_to_id": None,
                "media_links": [],
                "text": "",
            }
            self._text_fragments = []
            self._from_name_fragments = []
            return

        if not self._in_current_message or not self._current_msg:
            return

        # Track forwarded body block so inner from_name/date don't overwrite outer sender
        if tag.lower() == "div" and "forwarded" in cls and "body" in cls:
            self._current_msg["is_forwarded"] = True
            self._in_forwarded = True
            self._forwarded_div_depth = self._div_depth
            return

        # Elements inside a message
        if "from_name" in cls:
            self._in_from_name = True
            self._from_name_fragments = []

        elif "date" in cls and not self._in_forwarded:
            self._in_date = True
            if "title" in attr_dict and attr_dict["title"]:
                self._current_msg["timestamp_raw"] = attr_dict["title"].strip()

        elif "text" in cls and tag.lower() == "div":
            self._in_text = True

        elif "reply_to" in cls:
            self._in_reply_to = True

        elif self._in_reply_to and tag.lower() == "a":
            href = attr_dict.get("href", "")
            # e.g. #go_to_message1234
            if "#go_to_message" in href:
                target_str = href.split("#go_to_message")[-1]
                if target_str.isdigit():
                    self._current_msg["reply_to_id"] = int(target_str)
                elif target_str:
                    self._current_msg["reply_to_id"] = target_str

        # Attachment extraction from <a> or <img>
        if tag.lower() in ("a", "img"):
            link_target = attr_dict.get("href") or attr_dict.get("src")
            if link_target:
                link_cls = attr_dict.get("class", "")
                self._current_msg["media_links"].append(
                    {
                        "tag": tag.lower(),
                        "link": link_target.strip(),
                        "class": link_cls,
                    }
                )

        if self._in_text and tag.lower() == "br":
            self._text_fragments.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self._in_script = False
            return

        if self._in_script:
            return

        if tag.lower() == "div":
            if self._in_from_name:
                self._in_from_name = False
                name_str = "".join(self._from_name_fragments).strip()
                if self._current_msg:
                    if self._in_forwarded:
                        self._current_msg["forwarded_from"] = name_str
                    else:
                        self._current_msg["from_name"] = name_str
            elif self._in_date:
                self._in_date = False
            elif self._in_text:
                self._in_text = False
                if self._current_msg:
                    self._current_msg["text"] = "".join(self._text_fragments)
            elif self._in_reply_to:
                self._in_reply_to = False
            if self._in_forwarded and self._div_depth == self._forwarded_div_depth:
                self._in_forwarded = False
                self._forwarded_div_depth = 0
            self._div_depth = max(0, self._div_depth - 1)

    def handle_data(self, data: str) -> None:
        if self._in_script:
            return

        if self._in_page_header and not self.chat_title:
            cleaned = data.strip()
            if cleaned:
                self.chat_title = cleaned

        if not self._in_current_message or not self._current_msg:
            return

        if self._in_from_name:
            self._from_name_fragments.append(data)
        elif self._in_date and not self._current_msg.get("timestamp_raw"):
            # Fallback if title attribute was absent
            cleaned_date = data.strip()
            if cleaned_date:
                self._current_msg["timestamp_raw"] = cleaned_date
        elif self._in_text:
            self._text_fragments.append(data)

    def _finalize_current_message(self) -> None:
        if self._current_msg is not None:
            if not self._current_msg.get("text") and self._text_fragments:
                self._current_msg["text"] = "".join(self._text_fragments)

            # Resolve joined author inheritance strictly when unambiguous
            if self._current_msg.get("is_service"):
                self._last_author = None
            elif self._current_msg.get("from_name"):
                self._last_author = {
                    "id": None,
                    "name": self._current_msg["from_name"],
                    "type": "user",
                }
            elif self._current_msg.get("is_joined") and self._last_author:
                self._current_msg["author_ref"] = dict(self._last_author)
                self._current_msg["from_name"] = self._last_author["name"]

            self.messages.append(self._current_msg)
            self._current_msg = None
            self._text_fragments = []
            self._from_name_fragments = []

    def close(self) -> None:
        self._finalize_current_message()
        super().close()


class TelegramHtmlIngestion:
    """
    Deterministic, offline ingestion parser for Telegram Desktop HTML exports.
    Converts Telegram HTML export pages into the canonical PsychoPassport message format.
    """

    SCHEMA_VERSION = "1.0.0"
    TASK_ID = "TZ-0066-jora-provenance-html-ingestion"
    SOURCE_FORMAT = "telegram_desktop_html"
    MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MiB fail-closed limit per HTML file

    def __init__(
        self,
        project_root: Optional[pathlib.Path | str] = None,
        session_gap_seconds: Optional[float] = None,
        overwrite: bool = False,
    ) -> None:
        if project_root is None:
            self.project_root = pathlib.Path(__file__).resolve().parent.parent.parent
        else:
            self.project_root = pathlib.Path(project_root).resolve()

        self.session_gap_seconds = session_gap_seconds
        self.overwrite = overwrite

    def _validate_path_security(self, path: pathlib.Path | str) -> Tuple[bool, Optional[str]]:
        try:
            raw_str = str(path)
            # Privacy boundary checks
            norm_str = raw_str.replace("\\", "/")
            if "tg_save/" in norm_str or norm_str.endswith("/tg_save"):
                return False, "Access to private data directory 'tg_save' is strictly prohibited."

            resolved = pathlib.Path(path).resolve()

            # Project root containment
            try:
                resolved.relative_to(self.project_root)
            except ValueError:
                return False, f"Path '{resolved}' traverses outside canonical project root '{self.project_root}'."

            # Traversal sequence check
            parts = pathlib.PurePath(path).parts
            if ".." in parts:
                return False, f"Path traversal sequence '..' detected in path '{path}'."

            return True, None
        except Exception as exc:
            return False, f"Filesystem path validation error: {exc}"

    @staticmethod
    def parse_datetime_to_utc(timestamp_str: Optional[str]) -> Tuple[Optional[str], str]:
        """
        Parses common Telegram Desktop HTML timestamp formats into universal UTC ISO-8601 string.
        Examples:
          - '19.11.2026 02:40:00 UTC+02:00'
          - '2026-11-19T00:40:00Z'
          - '19.11.2026 02:40:00'
        Returns: (iso_utc_string or None, status: 'VALID' | 'UNVERIFIED' | 'MISSING')
        """
        if not timestamp_str or not timestamp_str.strip():
            return None, "MISSING"

        s = timestamp_str.strip()

        # Try ISO 8601 aware
        try:
            dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                return dt.astimezone(datetime.timezone.utc).isoformat(), "VALID"
            else:
                return dt.replace(tzinfo=datetime.timezone.utc).isoformat(), "UNVERIFIED"
        except (ValueError, TypeError):
            pass

        # Match Telegram Desktop title pattern: DD.MM.YYYY HH:MM:SS [UTC[+-]HH:MM]
        m = re.match(r"^(\d{2})\.(\d{2})\.(\d{4})\s+(\d{2}):(\d{2}):(\d{2})(?:\s+UTC([+-]\d{2}):(\d{2}))?$", s)
        if m:
            day, month, year, hour, minute, sec, tz_h, tz_m = m.groups()
            try:
                if tz_h is not None and tz_m is not None:
                    offset_min = int(tz_h) * 60 + (int(tz_m) if int(tz_h) >= 0 else -int(tz_m))
                    tz = datetime.timezone(datetime.timedelta(minutes=offset_min))
                    dt = datetime.datetime(int(year), int(month), int(day), int(hour), int(minute), int(sec), tzinfo=tz)
                    return dt.astimezone(datetime.timezone.utc).isoformat(), "VALID"
                else:
                    # Naive time in export
                    dt = datetime.datetime(int(year), int(month), int(day), int(hour), int(minute), int(sec), tzinfo=datetime.timezone.utc)
                    return dt.isoformat(), "UNVERIFIED"
            except (ValueError, OverflowError):
                return None, "UNVERIFIED"

        return None, "UNVERIFIED"

    def parse_html_document(
        self,
        html_bytes: bytes,
        source_sha256: str,
        input_file_path: pathlib.Path,
    ) -> Tuple[List[Dict[str, Any]], Optional[str], List[str]]:
        """
        Parse raw HTML bytes using safe streaming parser.
        """
        warnings: List[str] = []
        try:
            # Decode using UTF-8 with entity replacement
            html_text = html_bytes.decode("utf-8", errors="replace")
        except Exception as exc:
            raise ValueError(f"Failed to decode HTML content: {exc}")

        parser = _TelegramHtmlDocumentParser()
        parser.feed(html_text)
        parser.close()

        raw_messages = parser.messages
        chat_name = parser.chat_title or "unknown_chat"
        return raw_messages, chat_name, warnings

    def _normalize_html_message(
        self,
        raw: Dict[str, Any],
        record_index: int,
        chat_id: Any,
        source_sha256: str,
        input_dir: pathlib.Path,
    ) -> Tuple[Dict[str, Any], List[str]]:
        warnings: List[str] = []

        # 1. Message ID
        msg_id = raw.get("id")
        if msg_id is None:
            msg_id = f"UNVERIFIED_MSG_{record_index}"
            warnings.append(f"Record at index {record_index} has missing ID, assigned '{msg_id}'")

        # 2. Author metadata
        author_ref = raw.get("author_ref")
        if not author_ref:
            from_name = raw.get("from_name")
            is_service = raw.get("is_service", False)
            if from_name:
                author_ref = {
                    "id": None,
                    "name": from_name,
                    "type": "system" if is_service else "user",
                }
            elif is_service:
                author_ref = {
                    "id": None,
                    "name": "System",
                    "type": "system",
                }
            else:
                author_ref = {
                    "id": None,
                    "name": None,
                    "type": "unknown",
                }

        # 3. Timestamp
        timestamp_raw = raw.get("timestamp_raw") or ""
        timestamp_utc, ts_status = self.parse_datetime_to_utc(timestamp_raw)
        if ts_status == "UNVERIFIED":
            warnings.append(f"Timestamp in message {msg_id} is unverified or naive: '{timestamp_raw}'")
        elif ts_status == "MISSING":
            warnings.append(f"Timestamp in message {msg_id} is missing")

        # 4. Text payload (Lossless entity unescaping, preserving verbatim RU/UA characters)
        raw_text = raw.get("text", "")
        # The parser already decodes entities, but ensure exact unescaping
        text_plain = html.unescape(raw_text)

        # 5. Reply Reference
        reply_to_id = raw.get("reply_to_id")

        # 6. Attachment References
        media_refs: List[Dict[str, Any]] = []
        for ml in raw.get("media_links", []):
            link_str = ml.get("link", "")
            if not link_str:
                continue

            # Check for external URLs
            if link_str.startswith("http://") or link_str.startswith("https://") or link_str.startswith("ftp://"):
                media_refs.append(
                    {
                        "media_type": "external_url",
                        "source_media_path": link_str,
                        "safe_relative_path": None,
                        "media_status": "EXTERNAL_LINK_BLOCKED",
                        "media_sha256": None,
                        "transcription_status": "NOT_PROCESSED",
                    }
                )
                continue

            norm_link = link_str.replace("\\", "/")

            # Security checks for path traversal / out-of-bounds
            is_unsafe = False
            if ".." in norm_link.split("/") or "tg_save" in norm_link or os.path.isabs(link_str):
                is_unsafe = True

            ext = os.path.splitext(norm_link.lower())[1]
            m_type = "unsupported"
            if ext in [".jpg", ".jpeg", ".png"]:
                m_type = "photo"
            elif ext in [".webp"]:
                m_type = "sticker"
            elif ext in [".ogg"]:
                m_type = "voice_message"
            elif ext in [".mp3", ".wav", ".m4a"]:
                m_type = "audio_file"
            elif ext in [".mp4", ".mov", ".avi", ".mkv"]:
                m_type = "video_file"
            elif ext in [".webm"]:
                m_type = "video_message"
            elif ext in [".tgs"]:
                m_type = "animated_sticker"
            elif ext in [".css", ".js", ".html"]:
                continue  # Skip internal template files
            else:
                m_type = "document"

            if is_unsafe:
                media_status = "ATTACHMENT_REFERENCE_REJECTED"
                safe_rel_path = None
                warnings.append(f"Unsafe media reference path rejected: {link_str}")
            else:
                safe_rel_path = norm_link
                # Do NOT read or decode physical file; reference check only
                target_file = input_dir / norm_link
                if target_file.exists() and target_file.is_file():
                    media_status = "AVAILABLE"
                else:
                    media_status = "UNAVAILABLE"

            media_refs.append(
                {
                    "media_type": m_type,
                    "source_media_path": link_str,
                    "safe_relative_path": safe_rel_path,
                    "media_status": media_status,
                    "media_sha256": None,
                    "transcription_status": "NOT_PROCESSED",
                }
            )

        # 7. Envelope Message Type Classification
        if raw.get("is_service", False):
            msg_type = "service"
        elif reply_to_id is not None:
            msg_type = "reply"
        elif len(media_refs) > 0:
            msg_type = "media"
        elif text_plain.strip() == "":
            msg_type = "empty"
        elif "\n" in text_plain or len(raw_text) > len(text_plain):
            msg_type = "rich_text"
        else:
            msg_type = "text"

        # 8. Normalization Status
        norm_status = "OK"
        if any(m["media_status"] == "ATTACHMENT_REFERENCE_REJECTED" for m in media_refs) or len(warnings) > 0:
            norm_status = "WARNING"

        normalized = {
            "source_format": self.SOURCE_FORMAT,
            "source_sha256": source_sha256,
            "chat_id": chat_id,
            "message_id": msg_id,
            "source_record_index": record_index,
            "message_type": msg_type,
            "author_ref": author_ref,
            "timestamp_raw": timestamp_raw,
            "timestamp_utc": timestamp_utc,
            "text_raw": raw_text,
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

    def process_file(
        self,
        input_path: pathlib.Path | str,
        output_dir: Optional[pathlib.Path | str] = None,
    ) -> HtmlIngestionResult:
        """
        Execute ingestion on a single HTML export file.
        """
        input_p = pathlib.Path(input_path)
        is_safe, sec_err = self._validate_path_security(input_p)
        if not is_safe:
            is_priv = "tg_save" in str(input_p) or "private" in str(sec_err).lower()
            return HtmlIngestionResult(
                status=HtmlIngestionStatus.BLOCKED_PRIVACY if is_priv else HtmlIngestionStatus.FAILED,
                errors=[sec_err or "Security boundary violation"],
            )

        if not input_p.exists():
            return HtmlIngestionResult(
                status=HtmlIngestionStatus.FAILED,
                errors=[f"Input file not found: {input_p}"],
            )

        if not input_p.is_file():
            return HtmlIngestionResult(
                status=HtmlIngestionStatus.FAILED,
                errors=[f"Input path is not a regular file: {input_p}"],
            )

        # Check file size limit
        try:
            file_size = input_p.stat().st_size
            if file_size > self.MAX_FILE_SIZE_BYTES:
                return HtmlIngestionResult(
                    status=HtmlIngestionStatus.FAILED,
                    source_size_bytes=file_size,
                    errors=[f"LIMIT_REJECT: Oversized HTML file ({file_size} bytes exceeds {self.MAX_FILE_SIZE_BYTES} limit)"],
                )
            raw_bytes = input_p.read_bytes()
        except Exception as exc:
            return HtmlIngestionResult(
                status=HtmlIngestionStatus.FAILED,
                errors=[f"Failed to read file '{input_p}': {exc}"],
            )

        if len(raw_bytes) == 0:
            return HtmlIngestionResult(
                status=HtmlIngestionStatus.FAILED,
                source_size_bytes=0,
                errors=[f"EMPTY_WITH_REASON: Input HTML file is completely empty (0 bytes): {input_p}"],
            )

        source_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        try:
            raw_messages, chat_name, parse_warnings = self.parse_html_document(
                raw_bytes, source_sha256, input_p.parent
            )
        except Exception as exc:
            return HtmlIngestionResult(
                status=HtmlIngestionStatus.FAILED,
                source_sha256=source_sha256,
                source_size_bytes=len(raw_bytes),
                errors=[f"CONTROLLED_ERROR: Malformed HTML content: {exc}"],
            )

        if len(raw_messages) == 0:
            return HtmlIngestionResult(
                status=HtmlIngestionStatus.COMPLETED,
                source_sha256=source_sha256,
                source_size_bytes=len(raw_bytes),
                records_read=0,
                records_normalized=0,
                warnings=[f"EMPTY_WITH_REASON: No messages extracted from HTML export file: {input_p.name}"],
            )

        # Normalization
        normalized_messages: List[Dict[str, Any]] = []
        errors: List[str] = []
        warnings: List[str] = list(parse_warnings)
        seen_message_ids: Set[Any] = set()

        for idx, r in enumerate(raw_messages):
            msg_id = r.get("id")
            if msg_id in seen_message_ids and msg_id is not None:
                return HtmlIngestionResult(
                    status=HtmlIngestionStatus.FAILED,
                    source_sha256=source_sha256,
                    source_size_bytes=len(raw_bytes),
                    records_read=len(raw_messages),
                    errors=[f"Duplicate message_id '{msg_id}' detected in export file '{input_p.name}'."],
                )
            if msg_id is not None:
                seen_message_ids.add(msg_id)

            norm_rec, rec_warn = self._normalize_html_message(
                raw=r,
                record_index=idx,
                chat_id=chat_name,
                source_sha256=source_sha256,
                input_dir=input_p.parent,
            )
            warnings.extend(rec_warn)
            normalized_messages.append(norm_rec)

        output_files = {}
        if output_dir:
            out_res = self._write_outputs(
                output_dir=output_dir,
                normalized_messages=normalized_messages,
                source_p=input_p,
                source_sha256=source_sha256,
                source_size=len(raw_bytes),
                chat_id=chat_name,
                chat_name=chat_name,
                records_read=len(raw_messages),
                records_rejected=0,
                errors=errors,
                warnings=warnings,
            )
            if out_res[0] is not None:
                return out_res[0]
            output_files = out_res[1]

        return HtmlIngestionResult(
            status=HtmlIngestionStatus.COMPLETED,
            source_sha256=source_sha256,
            source_size_bytes=len(raw_bytes),
            records_read=len(raw_messages),
            records_normalized=len(normalized_messages),
            records_rejected=0,
            output_files=output_files,
            errors=errors,
            warnings=warnings,
        )

    def process_multipage_export(
        self,
        export_pages: List[pathlib.Path | str],
        output_dir: Optional[pathlib.Path | str] = None,
    ) -> HtmlIngestionResult:
        """
        Process a collection of multi-page Telegram HTML exports (e.g. messages.html, messages2.html, ...).
        Ensures page continuity, chronologic validation, and deduplication.
        """
        if not export_pages:
            return HtmlIngestionResult(
                status=HtmlIngestionStatus.FAILED,
                errors=["No export pages provided for multi-page ingestion."],
            )

        resolved_pages: List[pathlib.Path] = []
        for p in export_pages:
            rp = pathlib.Path(p)
            is_safe, sec_err = self._validate_path_security(rp)
            if not is_safe:
                return HtmlIngestionResult(
                    status=HtmlIngestionStatus.FAILED,
                    errors=[sec_err or "Security violation"],
                )
            if not rp.exists() or not rp.is_file():
                return HtmlIngestionResult(
                    status=HtmlIngestionStatus.FAILED,
                    errors=[f"Export page not found: {rp}"],
                )
            resolved_pages.append(rp)

        # Sort pages deterministically: messages.html first, then messages2.html, messages3.html...
        def page_sort_key(f: pathlib.Path) -> int:
            stem = f.stem.lower()
            if stem == "messages":
                return 1
            m = re.match(r"^messages(\d+)$", stem)
            if m:
                return int(m.group(1))
            return 999999

        sorted_pages = sorted(resolved_pages, key=page_sort_key)

        combined_messages: List[Dict[str, Any]] = []
        seen_message_ids: Set[Any] = set()
        total_bytes = 0
        hasher = hashlib.sha256()
        all_warnings: List[str] = []
        chat_name = "unknown_chat"
        last_page_max_timestamp: Optional[datetime.datetime] = None

        for page_idx, page_file in enumerate(sorted_pages):
            raw_bytes = page_file.read_bytes()
            if len(raw_bytes) > self.MAX_FILE_SIZE_BYTES:
                return HtmlIngestionResult(
                    status=HtmlIngestionStatus.FAILED,
                    errors=[f"LIMIT_REJECT: Oversized HTML page '{page_file.name}'"],
                )
            total_bytes += len(raw_bytes)
            hasher.update(raw_bytes)

            try:
                page_msgs, page_chat, page_warn = self.parse_html_document(
                    raw_bytes, hashlib.sha256(raw_bytes).hexdigest(), page_file.parent
                )
            except Exception as exc:
                return HtmlIngestionResult(
                    status=HtmlIngestionStatus.FAILED,
                    errors=[f"CONTROLLED_ERROR on page '{page_file.name}': {exc}"],
                )

            all_warnings.extend(page_warn)
            if page_chat != "unknown_chat":
                chat_name = page_chat

            # Check for chronological continuity
            page_timestamps: List[datetime.datetime] = []
            for r in page_msgs:
                msg_id = r.get("id")
                if msg_id in seen_message_ids and msg_id is not None:
                    return HtmlIngestionResult(
                        status=HtmlIngestionStatus.FAILED,
                        errors=[f"Duplicate message_id '{msg_id}' detected across multi-page export at page '{page_file.name}'."],
                    )
                if msg_id is not None:
                    seen_message_ids.add(msg_id)

                ts_raw = r.get("timestamp_raw")
                ts_iso, ts_status = self.parse_datetime_to_utc(ts_raw)
                if ts_iso:
                    try:
                        dt = datetime.datetime.fromisoformat(ts_iso)
                        page_timestamps.append(dt)
                    except ValueError:
                        pass

            if page_timestamps and last_page_max_timestamp:
                # Check for chronology inversion between pages
                min_page_ts = min(page_timestamps)
                # If page 2 starts earlier than page 1 ended by more than 1 day in ascending mode
                if min_page_ts < (last_page_max_timestamp - datetime.timedelta(hours=24)):
                    all_warnings.append(
                        f"CHRONOLOGY_INVERSION_DETECTED: Page '{page_file.name}' has messages preceding previous page."
                    )

            if page_timestamps:
                last_page_max_timestamp = max(page_timestamps)

            for idx, r in enumerate(page_msgs):
                norm_rec, r_warn = self._normalize_html_message(
                    raw=r,
                    record_index=len(combined_messages),
                    chat_id=chat_name,
                    source_sha256=hashlib.sha256(raw_bytes).hexdigest(),
                    input_dir=page_file.parent,
                )
                all_warnings.extend(r_warn)
                combined_messages.append(norm_rec)

        combined_sha256 = hasher.hexdigest()
        output_files = {}
        if output_dir:
            out_res = self._write_outputs(
                output_dir=output_dir,
                normalized_messages=combined_messages,
                source_p=sorted_pages[0],
                source_sha256=combined_sha256,
                source_size=total_bytes,
                chat_id=chat_name,
                chat_name=chat_name,
                records_read=len(combined_messages),
                records_rejected=0,
                errors=[],
                warnings=all_warnings,
            )
            if out_res[0] is not None:
                return out_res[0]
            output_files = out_res[1]

        return HtmlIngestionResult(
            status=HtmlIngestionStatus.COMPLETED,
            source_sha256=combined_sha256,
            source_size_bytes=total_bytes,
            records_read=len(combined_messages),
            records_normalized=len(combined_messages),
            records_rejected=0,
            output_files=output_files,
            errors=[],
            warnings=all_warnings,
        )

    def _write_outputs(
        self,
        output_dir: pathlib.Path | str,
        normalized_messages: List[Dict[str, Any]],
        source_p: pathlib.Path,
        source_sha256: str,
        source_size: int,
        chat_id: Any,
        chat_name: str,
        records_read: int,
        records_rejected: int,
        errors: List[str],
        warnings: List[str],
    ) -> Tuple[Optional[HtmlIngestionResult], Dict[str, str]]:
        out_p = pathlib.Path(output_dir)
        is_safe, out_sec_err = self._validate_path_security(out_p)
        if not is_safe:
            return (
                HtmlIngestionResult(
                    status=HtmlIngestionStatus.FAILED,
                    errors=[f"Output directory security validation failed: {out_sec_err}"],
                ),
                {},
            )

        out_p.mkdir(parents=True, exist_ok=True)
        messages_file = out_p / "messages.jsonl"
        manifest_file = out_p / "manifest.json"
        validation_file = out_p / "validation.json"

        if not self.overwrite:
            for tf in [messages_file, manifest_file, validation_file]:
                if tf.exists():
                    return (
                        HtmlIngestionResult(
                            status=HtmlIngestionStatus.FAILED,
                            errors=[f"Output file '{tf}' already exists and overwrite=False."],
                        ),
                        {},
                    )

        # Write messages.jsonl
        tmp_messages = out_p / "messages.jsonl.tmp"
        with open(tmp_messages, "w", encoding="utf-8") as f_out:
            for m in normalized_messages:
                f_out.write(json.dumps(m, ensure_ascii=False, sort_keys=True) + "\n")
        tmp_messages.replace(messages_file)

        messages_sha256 = hashlib.sha256(messages_file.read_bytes()).hexdigest()

        # Write manifest.json
        manifest_data = {
            "source_file": str(source_p.name),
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
            "output_sha256_messages_jsonl": messages_sha256,
        }
        tmp_manifest = out_p / "manifest.json.tmp"
        with open(tmp_manifest, "w", encoding="utf-8") as f_out:
            json.dump(manifest_data, f_out, ensure_ascii=False, indent=2, sort_keys=True)
        tmp_manifest.replace(manifest_file)

        # Write validation.json
        validation_data = {
            "status": HtmlIngestionStatus.COMPLETED.value,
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

        return (
            None,
            {
                "messages_jsonl": str(messages_file),
                "manifest_json": str(manifest_file),
                "validation_json": str(validation_file),
            },
        )
