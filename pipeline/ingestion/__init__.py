"""
PsychoPassport Engine (proff) - Ingestion Pipeline Package
Governance: PGSM v1.0.0
Phase: PH-05 - Multimodal Ingestion & Normalization Architecture
"""

from .telegram_json import TelegramJsonIngestion, IngestionResult, IngestionStatus
from .telegram_html import TelegramHtmlIngestion, HtmlIngestionResult, HtmlIngestionStatus

__all__ = [
    "TelegramJsonIngestion",
    "IngestionResult",
    "IngestionStatus",
    "TelegramHtmlIngestion",
    "HtmlIngestionResult",
    "HtmlIngestionStatus",
]
