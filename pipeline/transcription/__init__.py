"""Offline speech-to-text (STT) transcription package for PsychoPassport Engine."""

from pipeline.transcription.offline_stt import (
    ALLOWED_STT_STATUSES,
    OfflineSttConfig,
    OfflineSttRunner,
    compute_file_sha256,
    detect_repetition_hallucination,
)

__all__ = [
    "ALLOWED_STT_STATUSES",
    "OfflineSttConfig",
    "OfflineSttRunner",
    "compute_file_sha256",
    "detect_repetition_hallucination",
]
