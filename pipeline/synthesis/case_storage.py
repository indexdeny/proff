"""Encrypted Case Storage Engine for PsychoPassport Engine (proff).

Implements application-level authenticated encryption (AEAD AES-256-GCM),
case-level key isolation, encrypted envelopes, atomic persistence,
authorized decryption, and privacy lifecycle integration per TZ-0074.
"""

from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import json
import os
import pathlib
import secrets
import shutil
import sys
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

# Cryptographic backend (FR-74-03)
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _CRYPTO_AVAILABLE = True
except ImportError:
    AESGCM = None  # type: ignore
    _CRYPTO_AVAILABLE = False


# =============================================================================
# Exceptions Taxonomy
# =============================================================================

class EncryptedStorageError(Exception):
    """Base exception for encrypted case storage operations."""

    def __init__(self, message: str, code: str = "ENCRYPTED_STORAGE_ERROR"):
        super().__init__(message)
        self.message = message
        self.code = code


class CryptoBackendUnavailableError(EncryptedStorageError):
    """Raised when trusted cryptographic backend is missing or unverified."""


class UnsupportedAlgorithmError(EncryptedStorageError):
    """Raised when an unapproved cryptographic algorithm is requested."""


class UnsupportedEnvelopeVersionError(EncryptedStorageError):
    """Raised when an unapproved or incompatible envelope version is read."""


class IntegrityVerificationError(EncryptedStorageError):
    """Raised when ciphertext, authentication tag, or associated data verification fails."""


class NonceReuseError(EncryptedStorageError):
    """Raised when an encryption attempt attempts to reuse a nonce with the same key."""


class KeyProviderError(EncryptedStorageError):
    """Raised when key provider is missing, invalid, or misconfigured."""


class LiveKeyCustodyError(EncryptedStorageError):
    """Raised when synthetic or unverified keys are used in live mode."""


class CrossCaseAccessError(EncryptedStorageError):
    """Raised when cross-case key or artifact access is attempted."""


class KeyRevokedError(EncryptedStorageError):
    """Raised when accessing or decrypting with a revoked key."""


class KeyNotFoundError(EncryptedStorageError):
    """Raised when the specified key identifier is not found."""


class StorageAuthorizationError(EncryptedStorageError):
    """Raised when principal, session, or ABAC authorization fails."""


class ProtectedStorageViolationError(EncryptedStorageError):
    """Raised when plaintext fallback or legacy writer bypass is attempted in protected mode."""


# =============================================================================
# Key Context & Providers (FR-74-04, FR-74-05)
# =============================================================================

class CaseKeyContext:
    """Represents a 256-bit Case Data Encryption Key (DEK) with isolation metadata."""

    def __init__(
        self,
        case_id: str,
        key_id: str,
        raw_key: bytes,
        key_version: int = 1,
        backend: str = "SYNTHETIC",
        status: str = "ACTIVE",
    ):
        if len(raw_key) != 32:
            raise KeyProviderError("Key length must be exactly 32 bytes (256 bits)", code="INVALID_KEY_LENGTH")
        self.case_id = case_id
        self.key_id = key_id
        self._raw_key = raw_key
        self.key_version = key_version
        self.backend = backend
        self.status = status
        self.created_at = datetime.datetime.now(datetime.timezone.utc)
        self._used_nonces: Set[bytes] = set()

    @property
    def raw_key(self) -> bytes:
        if self.status != "ACTIVE":
            raise KeyRevokedError(
                f"Key '{self.key_id}' for case '{self.case_id}' has status '{self.status}'",
                code="KEY_REVOKED",
            )
        return self._raw_key

    def record_nonce(self, nonce: bytes) -> None:
        """Enforce strict nonce uniqueness per key (INV-74-09, E74-07)."""
        if nonce in self._used_nonces:
            raise NonceReuseError(
                f"Nonce reuse detected for key '{self.key_id}' (E74-07)",
                code="NONCE_REUSE_DETECTED",
            )
        self._used_nonces.add(nonce)

    def revoke(self) -> None:
        self.status = "REVOKED"

    def destroy(self) -> None:
        self.status = "DESTROYED"
        # Overwrite in-memory key buffer
        self._raw_key = b"\x00" * 32


class BaseKeyProvider:
    """Abstract interface for case-level key management."""

    def get_or_create_key(self, case_id: str) -> CaseKeyContext:
        raise NotImplementedError

    def get_key(self, case_id: str, key_id: str) -> CaseKeyContext:
        raise NotImplementedError

    def revoke_key(self, case_id: str, key_id: str) -> None:
        raise NotImplementedError

    def destroy_key(self, case_id: str, key_id: str) -> None:
        raise NotImplementedError

    def rotate_key(self, case_id: str) -> CaseKeyContext:
        raise NotImplementedError


class SyntheticKeyProvider(BaseKeyProvider):
    """In-memory key provider for isolated synthetic test environments."""

    def __init__(self, mode: str = "SYNTHETIC"):
        self.mode = mode
        self._keys: Dict[str, Dict[str, CaseKeyContext]] = {}  # case_id -> {key_id: CaseKeyContext}

    def _check_mode(self) -> None:
        if self.mode == "LIVE":
            raise LiveKeyCustodyError(
                "Synthetic key provider is strictly prohibited in LIVE mode (INV-74-20, E74-11)",
                code="SYNTHETIC_KEY_IN_LIVE_MODE",
            )

    def get_or_create_key(self, case_id: str) -> CaseKeyContext:
        self._check_mode()
        if not case_id or not isinstance(case_id, str):
            raise KeyProviderError("Invalid case_id", code="INVALID_CASE_ID")

        if case_id not in self._keys or not self._keys[case_id]:
            raw_key = secrets.token_bytes(32)
            key_id = f"dek_{uuid.uuid4().hex[:16]}"
            ctx = CaseKeyContext(
                case_id=case_id,
                key_id=key_id,
                raw_key=raw_key,
                key_version=1,
                backend="SYNTHETIC",
                status="ACTIVE",
            )
            self._keys[case_id] = {key_id: ctx}
            return ctx

        # Return latest active key
        active_keys = [k for k in self._keys[case_id].values() if k.status == "ACTIVE"]
        if active_keys:
            return active_keys[-1]

        # All keys revoked; generate new version
        new_ver = len(self._keys[case_id]) + 1
        raw_key = secrets.token_bytes(32)
        key_id = f"dek_{uuid.uuid4().hex[:16]}"
        ctx = CaseKeyContext(
            case_id=case_id,
            key_id=key_id,
            raw_key=raw_key,
            key_version=new_ver,
            backend="SYNTHETIC",
            status="ACTIVE",
        )
        self._keys[case_id][key_id] = ctx
        return ctx

    def get_key(self, case_id: str, key_id: str) -> CaseKeyContext:
        self._check_mode()
        # Cross-case check: verify if key exists under a different case
        for other_cid, key_map in self._keys.items():
            if other_cid != case_id and key_id in key_map:
                raise CrossCaseAccessError(
                    f"Key '{key_id}' belongs to case '{other_cid}', not '{case_id}' (E74-03, E74-25)",
                    code="CROSS_CASE_ACCESS_DENIED",
                )

        if case_id not in self._keys or key_id not in self._keys[case_id]:
            raise KeyNotFoundError(f"Key '{key_id}' not found for case '{case_id}'", code="KEY_NOT_FOUND")

        ctx = self._keys[case_id][key_id]
        if ctx.status != "ACTIVE":
            raise KeyRevokedError(f"Key '{key_id}' is revoked or destroyed", code="KEY_REVOKED")
        return ctx

    def revoke_key(self, case_id: str, key_id: str) -> None:
        self._check_mode()
        ctx = self.get_key(case_id, key_id)
        ctx.revoke()

    def destroy_key(self, case_id: str, key_id: str) -> None:
        self._check_mode()
        if case_id in self._keys and key_id in self._keys[case_id]:
            self._keys[case_id][key_id].destroy()

    def rotate_key(self, case_id: str) -> CaseKeyContext:
        """Rotate case key by marking active keys rotated/revoked and issuing next key_version."""
        self._check_mode()
        if case_id not in self._keys or not self._keys[case_id]:
            return self.get_or_create_key(case_id)
        for ctx in self._keys[case_id].values():
            if ctx.status == "ACTIVE":
                ctx.revoke()
        new_ver = max(k.key_version for k in self._keys[case_id].values()) + 1
        raw_key = secrets.token_bytes(32)
        key_id = f"dek_{uuid.uuid4().hex[:16]}"
        ctx = CaseKeyContext(
            case_id=case_id,
            key_id=key_id,
            raw_key=raw_key,
            key_version=new_ver,
            backend="SYNTHETIC",
            status="ACTIVE",
        )
        self._keys[case_id][key_id] = ctx
        return ctx


class LocalDPAPIKeyProvider(BaseKeyProvider):
    """OS-backed local key provider wrapping DEKs with Windows DPAPI."""

    def __init__(self, storage_dir: pathlib.Path, mode: str = "LOCAL"):
        self.storage_dir = pathlib.Path(storage_dir).resolve()
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.mode = mode
        self._cache: Dict[str, Dict[str, CaseKeyContext]] = {}

    def _dpapi_protect(self, secret: bytes) -> bytes:
        if sys.platform != "win32":
            raise KeyProviderError("DPAPI requires win32 platform", code="DPAPI_UNAVAILABLE")
        import ctypes
        import ctypes.wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.windll.crypt32  # type: ignore
        in_blob = DATA_BLOB(len(secret), ctypes.cast(ctypes.c_char_p(secret), ctypes.POINTER(ctypes.c_char)))
        out_blob = DATA_BLOB()

        ret = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "PsychoPassportCaseDEK",
            None,
            None,
            None,
            0,
            ctypes.byref(out_blob),
        )
        if not ret:
            raise KeyProviderError("DPAPI CryptProtectData failed", code="DPAPI_PROTECT_FAILED")

        data = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)  # type: ignore
        return data

    def _dpapi_unprotect(self, cipher: bytes) -> bytes:
        if sys.platform != "win32":
            raise KeyProviderError("DPAPI requires win32 platform", code="DPAPI_UNAVAILABLE")
        import ctypes
        import ctypes.wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.windll.crypt32  # type: ignore
        in_blob = DATA_BLOB(len(cipher), ctypes.cast(ctypes.c_char_p(cipher), ctypes.POINTER(ctypes.c_char)))
        out_blob = DATA_BLOB()

        ret = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            0,
            ctypes.byref(out_blob),
        )
        if not ret:
            raise KeyProviderError("DPAPI CryptUnprotectData failed", code="DPAPI_UNPROTECT_FAILED")

        data = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)  # type: ignore
        return data

    def _write_meta(self, case_dir: pathlib.Path, key_id: str, case_id: str, key_version: int, status: str) -> None:
        meta_file = case_dir / f"{key_id}.meta.json"
        meta_file.write_text(
            json.dumps(
                {
                    "key_id": key_id,
                    "case_id": case_id,
                    "key_version": key_version,
                    "status": status,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    def _read_meta(self, case_dir: pathlib.Path, key_id: str) -> Dict[str, Any]:
        meta_file = case_dir / f"{key_id}.meta.json"
        if meta_file.exists():
            try:
                return json.loads(meta_file.read_text(encoding="utf-8"))
            except Exception:
                # Corrupted metadata fails closed as REVOKED
                return {"key_id": key_id, "key_version": 1, "status": "REVOKED"}
        return {"key_id": key_id, "key_version": 1, "status": "ACTIVE"}

    def get_or_create_key(self, case_id: str) -> CaseKeyContext:
        case_dir = self.storage_dir / case_id
        case_dir.mkdir(parents=True, exist_ok=True)

        existing = sorted(case_dir.glob("*.dek.enc"))
        active_candidates: List[Tuple[int, pathlib.Path, str, Dict[str, Any]]] = []
        max_ver = 0
        for kf in existing:
            kid = kf.name.replace(".dek.enc", "")
            meta = self._read_meta(case_dir, kid)
            ver = int(meta.get("key_version", 1))
            max_ver = max(max_ver, ver)
            if meta.get("status", "ACTIVE") == "ACTIVE":
                active_candidates.append((ver, kf, kid, meta))

        if not active_candidates:
            new_ver = max_ver + 1 if existing else 1
            raw_key = secrets.token_bytes(32)
            key_id = f"dek_{uuid.uuid4().hex[:16]}"
            wrapped = self._dpapi_protect(raw_key)
            key_file = case_dir / f"{key_id}.dek.enc"
            key_file.write_bytes(wrapped)
            self._write_meta(case_dir, key_id, case_id, new_ver, "ACTIVE")
            ctx = CaseKeyContext(
                case_id=case_id,
                key_id=key_id,
                raw_key=raw_key,
                key_version=new_ver,
                backend="LOCAL_DPAPI",
                status="ACTIVE",
            )
            if case_id not in self._cache:
                self._cache[case_id] = {}
            self._cache[case_id][key_id] = ctx
            return ctx

        active_candidates.sort(key=lambda t: t[0])
        ver, key_file, key_id, _ = active_candidates[-1]
        if case_id in self._cache and key_id in self._cache[case_id]:
            cached = self._cache[case_id][key_id]
            if cached.status == "ACTIVE":
                return cached

        raw_key = self._dpapi_unprotect(key_file.read_bytes())
        ctx = CaseKeyContext(
            case_id=case_id,
            key_id=key_id,
            raw_key=raw_key,
            key_version=ver,
            backend="LOCAL_DPAPI",
            status="ACTIVE",
        )
        if case_id not in self._cache:
            self._cache[case_id] = {}
        self._cache[case_id][key_id] = ctx
        return ctx

    def get_key(self, case_id: str, key_id: str) -> CaseKeyContext:
        # Cross-case check across directory structure
        for other_dir in self.storage_dir.iterdir():
            if other_dir.is_dir() and other_dir.name != case_id:
                if (other_dir / f"{key_id}.dek.enc").exists():
                    raise CrossCaseAccessError(
                        f"Key '{key_id}' belongs to case '{other_dir.name}', not '{case_id}' (E74-03, E74-25)",
                        code="CROSS_CASE_ACCESS_DENIED",
                    )

        case_dir = self.storage_dir / case_id
        key_file = case_dir / f"{key_id}.dek.enc"
        meta = self._read_meta(case_dir, key_id)
        if meta.get("status") in {"REVOKED", "DESTROYED"}:
            raise KeyRevokedError(f"Key '{key_id}' is {meta.get('status')}", code="KEY_REVOKED")

        if not key_file.exists():
            raise KeyNotFoundError(f"Key file for '{key_id}' not found", code="KEY_NOT_FOUND")

        if case_id in self._cache and key_id in self._cache[case_id]:
            ctx = self._cache[case_id][key_id]
            if ctx.status != "ACTIVE":
                raise KeyRevokedError(f"Key '{key_id}' is revoked", code="KEY_REVOKED")
            return ctx

        raw_key = self._dpapi_unprotect(key_file.read_bytes())
        ver = int(meta.get("key_version", 1))
        ctx = CaseKeyContext(
            case_id=case_id,
            key_id=key_id,
            raw_key=raw_key,
            key_version=ver,
            backend="LOCAL_DPAPI",
            status="ACTIVE",
        )
        if case_id not in self._cache:
            self._cache[case_id] = {}
        self._cache[case_id][key_id] = ctx
        return ctx

    def revoke_key(self, case_id: str, key_id: str) -> None:
        ctx = self.get_key(case_id, key_id)
        ctx.revoke()
        self._write_meta(self.storage_dir / case_id, key_id, case_id, ctx.key_version, "REVOKED")

    def destroy_key(self, case_id: str, key_id: str) -> None:
        case_dir = self.storage_dir / case_id
        ver = 1
        if case_id in self._cache and key_id in self._cache[case_id]:
            ver = self._cache[case_id][key_id].key_version
            self._cache[case_id][key_id].destroy()
        elif (case_dir / f"{key_id}.meta.json").exists():
            ver = int(self._read_meta(case_dir, key_id).get("key_version", 1))
        key_file = case_dir / f"{key_id}.dek.enc"
        if key_file.exists():
            key_file.unlink()
        if case_dir.exists():
            self._write_meta(case_dir, key_id, case_id, ver, "DESTROYED")

    def rotate_key(self, case_id: str) -> CaseKeyContext:
        case_dir = self.storage_dir / case_id
        case_dir.mkdir(parents=True, exist_ok=True)
        for kf in case_dir.glob("*.dek.enc"):
            kid = kf.name.replace(".dek.enc", "")
            meta = self._read_meta(case_dir, kid)
            if meta.get("status", "ACTIVE") == "ACTIVE":
                self._write_meta(case_dir, kid, case_id, int(meta.get("key_version", 1)), "REVOKED")
                if case_id in self._cache and kid in self._cache[case_id]:
                    self._cache[case_id][kid].revoke()
        return self.get_or_create_key(case_id)


class HardwareKeyProviderInterface(BaseKeyProvider):
    """Abstract interface for future Hardware Security Module (HSM) / Cloud KMS custody."""

    def __init__(self):
        self.provider_status = "NOT_CONFIGURED"
        self.custody_type = "HARDWARE_HSM_OR_KMS"

    def is_available(self) -> bool:
        return False

    def get_or_create_key(self, case_id: str) -> CaseKeyContext:
        raise KeyProviderError(
            "Hardware key provider is not configured. BLK-10 remains OPEN (FR-74-05, E74-10)",
            code="HARDWARE_KEY_PROVIDER_NOT_CONFIGURED",
        )

    def get_key(self, case_id: str, key_id: str) -> CaseKeyContext:
        raise KeyProviderError(
            "Hardware key provider is not configured. BLK-10 remains OPEN",
            code="HARDWARE_KEY_PROVIDER_NOT_CONFIGURED",
        )

    def revoke_key(self, case_id: str, key_id: str) -> None:
        raise KeyProviderError("Hardware key provider is not configured", code="HARDWARE_KEY_PROVIDER_NOT_CONFIGURED")

    def destroy_key(self, case_id: str, key_id: str) -> None:
        raise KeyProviderError("Hardware key provider is not configured", code="HARDWARE_KEY_PROVIDER_NOT_CONFIGURED")


# =============================================================================
# Encrypted Envelope & Canonical Associated Data (FR-74-06)
# =============================================================================

class EncryptedEnvelope:
    """Standardized versioned envelope for AEAD encrypted artifacts."""

    SUPPORTED_VERSIONS = {"1.0.0"}
    SUPPORTED_ALGORITHMS = {"AES-256-GCM"}

    def __init__(
        self,
        artifact_id: str,
        case_id: str,
        artifact_type: str,
        key_id: str,
        key_version: int,
        nonce_b64: str,
        ciphertext_b64: str,
        format_version: str = "1.0.0",
        algorithm: str = "AES-256-GCM",
        created_at: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        if format_version not in self.SUPPORTED_VERSIONS:
            raise UnsupportedEnvelopeVersionError(
                f"Unsupported envelope format version '{format_version}' (E74-09)",
                code="UNSUPPORTED_ENVELOPE_VERSION",
            )
        if algorithm not in self.SUPPORTED_ALGORITHMS:
            raise UnsupportedAlgorithmError(
                f"Unsupported cryptographic algorithm '{algorithm}' (E74-08)",
                code="UNSUPPORTED_ALGORITHM",
            )

        self.format_version = format_version
        self.algorithm = algorithm
        self.artifact_id = artifact_id
        self.case_id = case_id
        self.artifact_type = artifact_type
        self.key_id = key_id
        self.key_version = key_version
        self.nonce_b64 = nonce_b64
        self.ciphertext_b64 = ciphertext_b64
        self.created_at = created_at or datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.metadata = metadata or {}

    @classmethod
    def compute_associated_data(
        cls,
        format_version: str,
        case_id: str,
        artifact_id: str,
        artifact_type: str,
        key_id: str,
        key_version: int,
    ) -> bytes:
        """Compute canonical associated data string for AEAD integrity binding (FR-74-06)."""
        canonical_str = (
            f"format={format_version}|"
            f"case_id={case_id}|"
            f"artifact_id={artifact_id}|"
            f"artifact_type={artifact_type}|"
            f"key_id={key_id}|"
            f"key_version={key_version}"
        )
        return canonical_str.encode("utf-8")

    def get_associated_data(self) -> bytes:
        return self.compute_associated_data(
            self.format_version,
            self.case_id,
            self.artifact_id,
            self.artifact_type,
            self.key_id,
            self.key_version,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "format_version": self.format_version,
            "algorithm": self.algorithm,
            "artifact_id": self.artifact_id,
            "case_id": self.case_id,
            "artifact_type": self.artifact_type,
            "key_id": self.key_id,
            "key_version": self.key_version,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
            "created_at": self.created_at,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EncryptedEnvelope:
        for field in ("format_version", "algorithm", "artifact_id", "case_id", "artifact_type", "key_id", "key_version", "nonce_b64", "ciphertext_b64"):
            if field not in data:
                raise IntegrityVerificationError(f"Missing required envelope field '{field}'", code="INVALID_ENVELOPE_SCHEMA")

        return cls(
            artifact_id=data["artifact_id"],
            case_id=data["case_id"],
            artifact_type=data["artifact_type"],
            key_id=data["key_id"],
            key_version=int(data["key_version"]),
            nonce_b64=data["nonce_b64"],
            ciphertext_b64=data["ciphertext_b64"],
            format_version=data["format_version"],
            algorithm=data["algorithm"],
            created_at=data.get("created_at"),
            metadata=data.get("metadata", {}),
        )


# =============================================================================
# Encrypted Case Storage Adapter (FR-74-07, FR-74-08, FR-74-12)
# =============================================================================

class EncryptedCaseStorageAdapter:
    """Primary protected storage boundary for sensitive analytical case artifacts."""

    CANONICAL_ARTIFACT_TYPES = {
        "NORMALIZED_MESSAGES",
        "EVIDENCE_INDEX",
        "DERIVED_OBSERVATIONS",
        "REPORT_DRAFT",
        "REVIEW_PACKET",
        "ANALYTICAL_CASE_BUNDLE",
    }

    # Map artifact types to PrivacyLifecycleManager data classes
    TYPE_TO_DATA_CLASS = {
        "NORMALIZED_MESSAGES": "normalized_messages",
        "EVIDENCE_INDEX": "evidence_index",
        "DERIVED_OBSERVATIONS": "derived_observations",
        "REPORT_DRAFT": "report_draft",
        "REVIEW_PACKET": "review_packet",
        "ANALYTICAL_CASE_BUNDLE": "report_draft",
    }

    def __init__(
        self,
        base_dir: pathlib.Path,
        key_provider: BaseKeyProvider,
        lifecycle_manager: Optional[Any] = None,
        session_manager: Optional[Any] = None,
        abac_engine: Optional[Any] = None,
        audit_logger: Optional[Any] = None,
        mode: str = "SYNTHETIC",
    ):
        if not _CRYPTO_AVAILABLE:
            raise CryptoBackendUnavailableError(
                "cryptography package with AESGCM is required (E74-10)",
                code="BLOCKED_CRYPTOGRAPHIC_BACKEND",
            )
        self.base_dir = pathlib.Path(base_dir).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.key_provider = key_provider
        self.lifecycle_manager = lifecycle_manager
        self.session_manager = session_manager
        self.abac_engine = abac_engine
        self.audit_logger = audit_logger
        self.mode = mode

    # -------------------------------------------------------------------------
    # Authorization & Lifecycle Helpers
    # -------------------------------------------------------------------------

    def _verify_caller_authorization(
        self,
        action: str,
        principal_id: str,
        session_token: Optional[str] = None,
        case_id: Optional[str] = None,
    ) -> None:
        """Verify session validity and ABAC clearance (FR-74-09, E74-12..14, E75-06)."""
        if self.mode == "LIVE" and (self.session_manager is None or self.abac_engine is None):
            raise StorageAuthorizationError(
                "LIVE mode requires both session_manager and abac_engine",
                code="AUTH_CONTROLS_REQUIRED",
            )

        # Session verification
        if self.session_manager:
            if not session_token:
                raise StorageAuthorizationError("Session token is required", code="AUTH_SESSION_REQUIRED")
            try:
                self.session_manager.validate_session(session_token, expected_principal_id=principal_id)
            except Exception as se:
                raise StorageAuthorizationError(f"Session validation failed: {se}", code="AUTH_SESSION_INVALID") from se

        # ABAC verification
        if self.abac_engine:
            if not case_id:
                raise StorageAuthorizationError("Case ID required for ABAC check", code="AUTH_CASE_REQUIRED")
            try:
                from pipeline.synthesis.human_review_runtime import ABACRequest
            except ImportError as ie:
                raise StorageAuthorizationError(
                    f"ABACRequest unavailable for enforcement: {ie}",
                    code="ABAC_IMPORT_FAILURE",
                ) from ie
            req = ABACRequest(
                principal_id=principal_id,
                action=action,
                resource_id=case_id,
                scope="PROTECTED_CASE",
                is_live_mode=(self.mode == "LIVE"),
            )
            decision = self.abac_engine.evaluate(req)
            if decision.get("decision") != "PERMIT":
                raise StorageAuthorizationError(
                    f"ABAC authorization denied for action '{action}': {decision.get('reason')}",
                    code="AUTH_ABAC_DENIED",
                )

    def _nonce_ledger_dir(self, case_id: str, key_id: str, key_version: int) -> pathlib.Path:
        return self.base_dir / case_id / ".nonces" / f"{key_id}_v{key_version}"

    def _verify_nonce_history_consistency(self, case_id: str, key_id: str, key_version: int) -> None:
        """E75-14: Detect missing/wiped nonce ledger when envelopes for this key already exist on disk."""
        case_dir = self.base_dir / case_id
        if not case_dir.exists():
            return
        ledger_dir = self._nonce_ledger_dir(case_id, key_id, key_version)
        for env_file in case_dir.glob("*.enc.json"):
            if env_file.name.startswith(".tmp_"):
                continue
            try:
                env_data = json.loads(env_file.read_text(encoding="utf-8"))
            except Exception:
                continue
            if env_data.get("key_id") == key_id and int(env_data.get("key_version", -1)) == key_version:
                try:
                    nonce_hex = base64.b64decode(env_data["nonce_b64"]).hex()
                except Exception as exc:
                    raise NonceReuseError(
                        f"Corrupted nonce in existing envelope '{env_file.name}'",
                        code="INCONSISTENT_NONCE_HISTORY",
                    ) from exc
                marker = ledger_dir / f"{nonce_hex}.lock"
                if not marker.exists():
                    raise NonceReuseError(
                        f"Reloaded key '{key_id}' (v{key_version}) has inconsistent nonce history: "
                        f"envelope '{env_file.name}' nonce missing from persistent ledger (E75-14)",
                        code="INCONSISTENT_NONCE_HISTORY",
                    )

    def _reserve_persistent_nonce(self, case_id: str, key_id: str, key_version: int, nonce: bytes) -> None:
        """FR-75-08: Atomically reserve nonce on disk via O_CREAT|O_EXCL before encryption."""
        ledger_dir = self._nonce_ledger_dir(case_id, key_id, key_version)
        ledger_dir.mkdir(parents=True, exist_ok=True)
        marker = ledger_dir / f"{nonce.hex()}.lock"
        try:
            fd = os.open(str(marker), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, f"{datetime.datetime.now(datetime.timezone.utc).isoformat()}\n".encode("ascii"))
            finally:
                os.close(fd)
        except FileExistsError as exc:
            raise NonceReuseError(
                f"Persistent nonce reuse detected for key '{key_id}' v{key_version} (E75-11..13)",
                code="NONCE_REUSE_DETECTED",
            ) from exc

    def _verify_retention_policy(
        self,
        artifact_type: str,
        created_at: Optional[datetime.datetime] = None,
        custom_ttl_seconds: Optional[int] = None,
    ) -> None:
        """Verify retention compliance before storage or decryption (FR-74-10, E74-16, E74-17)."""
        if not self.lifecycle_manager:
            return

        data_class = self.TYPE_TO_DATA_CLASS.get(artifact_type, "temporary_files")
        dt = created_at or datetime.datetime.now(datetime.timezone.utc)
        result = self.lifecycle_manager.evaluate_retention(
            data_class=data_class,
            created_at=dt,
            custom_ttl_seconds=custom_ttl_seconds,
        )

        if result.get("retention_status") == "OWNER_DECISION_REQUIRED":
            raise EncryptedStorageError(
                f"Retention policy required for data class '{data_class}' (E74-16)",
                code="DENIED_RETENTION_POLICY_REQUIRED",
            )
        if result.get("expired"):
            raise EncryptedStorageError(
                f"Artifact retention for data class '{data_class}' has expired (E74-17)",
                code="DENIED_RETENTION_EXPIRED",
            )

    # -------------------------------------------------------------------------
    # Core Operations: Store, Load, Delete, Revoke
    # -------------------------------------------------------------------------

    def store_artifact(
        self,
        case_id: str,
        artifact_id: str,
        artifact_type: str,
        payload: Any,
        principal_id: str,
        session_token: Optional[str] = None,
        custom_ttl_seconds: Optional[int] = None,
        allow_plaintext_fallback: bool = False,
        simulate_write_failure: bool = False,
        forced_nonce: Optional[bytes] = None,
    ) -> EncryptedEnvelope:
        """Serialize, encrypt via AEAD AES-256-GCM, and atomically persist an artifact envelope."""
        # E74-20: Plaintext fallback in protected flow is strictly rejected
        if allow_plaintext_fallback:
            raise ProtectedStorageViolationError(
                "Plaintext fallback in protected case storage is strictly prohibited (INV-74-14, E74-20)",
                code="REJECT_PLAINTEXT_FALLBACK",
            )

        if artifact_type not in self.CANONICAL_ARTIFACT_TYPES:
            raise EncryptedStorageError(f"Unknown artifact type '{artifact_type}'", code="UNKNOWN_ARTIFACT_TYPE")

        # 1. Authorize caller
        self._verify_caller_authorization("artifact.write", principal_id, session_token, case_id)

        # 2. Check retention policy
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        self._verify_retention_policy(artifact_type, created_at=now_dt, custom_ttl_seconds=custom_ttl_seconds)

        # 3. Retrieve case key
        key_ctx = self.key_provider.get_or_create_key(case_id)

        # 4. Serialize payload in memory
        if isinstance(payload, bytes):
            payload_bytes = payload
        else:
            payload_bytes = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")

        # 5. Generate nonce & enforce in-memory + persistent cross-process uniqueness (FR-75-08)
        self._verify_nonce_history_consistency(case_id, key_ctx.key_id, key_ctx.key_version)
        nonce = forced_nonce if forced_nonce is not None else secrets.token_bytes(12)
        key_ctx.record_nonce(nonce)
        self._reserve_persistent_nonce(case_id, key_ctx.key_id, key_ctx.key_version, nonce)

        # 6. Compute Associated Data
        aad = EncryptedEnvelope.compute_associated_data(
            format_version="1.0.0",
            case_id=case_id,
            artifact_id=artifact_id,
            artifact_type=artifact_type,
            key_id=key_ctx.key_id,
            key_version=key_ctx.key_version,
        )

        # 7. Authenticated Encryption
        aesgcm = AESGCM(key_ctx.raw_key)
        ciphertext = aesgcm.encrypt(nonce, payload_bytes, aad)

        # 8. Construct envelope
        envelope = EncryptedEnvelope(
            artifact_id=artifact_id,
            case_id=case_id,
            artifact_type=artifact_type,
            key_id=key_ctx.key_id,
            key_version=key_ctx.key_version,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
            created_at=now_dt.isoformat(),
            metadata={"payload_bytes": len(payload_bytes)},
        )

        # 9. Atomic Persistence (FR-74-12, E74-18, E74-19)
        case_dir = self.base_dir / case_id
        case_dir.mkdir(parents=True, exist_ok=True)
        final_path = case_dir / f"{artifact_id}.enc.json"

        # Check simulate failure
        if simulate_write_failure:
            raise EncryptedStorageError("Simulated permanent write failure (E74-19)", code="PERMANENT_WRITE_FAILURE")

        temp_path = case_dir / f".tmp_{uuid.uuid4().hex}_{artifact_id}.enc.json"
        try:
            temp_path.write_text(json.dumps(envelope.to_dict(), indent=2), encoding="utf-8")
            # Atomic replacement
            os.replace(temp_path, final_path)
        except Exception as e:
            if temp_path.exists():
                try:
                    temp_path.unlink()
                except Exception:
                    pass
            raise EncryptedStorageError(f"Atomic persistence failed: {e}", code="ATOMIC_WRITE_FAILURE") from e

        # 10. Audit emission
        if self.audit_logger:
            self.audit_logger.log_event(
                action="case.artifact_stored",
                principal_id=principal_id,
                scope=case_id,
                result="SUCCESS",
                metadata={
                    "artifact_id": artifact_id,
                    "artifact_type": artifact_type,
                    "key_id": key_ctx.key_id,
                },
            )

        return envelope

    def load_artifact(
        self,
        case_id: str,
        artifact_id: str,
        principal_id: str,
        session_token: Optional[str] = None,
        custom_ttl_seconds: Optional[int] = None,
    ) -> Any:
        """Load, authenticate, and decrypt an artifact envelope."""
        # 1. Authorize caller
        self._verify_caller_authorization("artifact.read", principal_id, session_token, case_id)

        case_dir = self.base_dir / case_id
        final_path = case_dir / f"{artifact_id}.enc.json"

        if not final_path.exists():
            raise EncryptedStorageError(
                f"Artifact '{artifact_id}' not found for case '{case_id}'",
                code="ARTIFACT_NOT_FOUND",
            )

        # 2. Read and parse envelope
        try:
            envelope_data = json.loads(final_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise IntegrityVerificationError(f"Malformed envelope JSON: {e}", code="MALFORMED_ENVELOPE")

        envelope = EncryptedEnvelope.from_dict(envelope_data)

        # 3. Cross-case verification (E74-03, E74-25)
        if envelope.case_id != case_id:
            raise CrossCaseAccessError(
                f"Envelope case_id '{envelope.case_id}' does not match requested case_id '{case_id}' (E74-03)",
                code="CROSS_CASE_ACCESS_DENIED",
            )

        # 4. Check retention policy
        created_dt = datetime.datetime.fromisoformat(envelope.created_at)
        self._verify_retention_policy(envelope.artifact_type, created_at=created_dt, custom_ttl_seconds=custom_ttl_seconds)

        # 5. Retrieve key & verify exact version match (E75-15)
        key_ctx = self.key_provider.get_key(case_id, envelope.key_id)
        if envelope.key_version != key_ctx.key_version:
            raise IntegrityVerificationError(
                f"Envelope key_version {envelope.key_version} does not match key '{envelope.key_id}' version {key_ctx.key_version} (E75-15)",
                code="KEY_VERSION_MISMATCH",
            )

        # 6. Reconstruct Associated Data
        aad = envelope.get_associated_data()

        # 7. Decode nonce and ciphertext
        try:
            nonce = base64.b64decode(envelope.nonce_b64)
            ciphertext = base64.b64decode(envelope.ciphertext_b64)
        except Exception as e:
            raise IntegrityVerificationError(f"Base64 decode failed: {e}", code="INVALID_BASE64")

        # 8. Authenticated Decryption (E74-02, E74-04..06)
        aesgcm = AESGCM(key_ctx.raw_key)
        try:
            decrypted_bytes = aesgcm.decrypt(nonce, ciphertext, aad)
        except Exception as e:
            raise IntegrityVerificationError(
                f"AEAD authentication or decryption failed: {e} (E74-02, E74-04..06)",
                code="INTEGRITY_VERIFICATION_FAILURE",
            ) from e

        # 9. Audit event
        if self.audit_logger:
            self.audit_logger.log_event(
                action="case.artifact_loaded",
                principal_id=principal_id,
                scope=case_id,
                result="SUCCESS",
                metadata={
                    "artifact_id": artifact_id,
                    "artifact_type": envelope.artifact_type,
                },
            )

        try:
            return json.loads(decrypted_bytes.decode("utf-8"))
        except Exception:
            return decrypted_bytes

    def revoke_case_key(
        self,
        case_id: str,
        key_id: str,
        principal_id: str,
        session_token: Optional[str] = None,
    ) -> None:
        """Revoke a case encryption key (FR-74-11, E74-15)."""
        self._verify_caller_authorization("key.revoke", principal_id, session_token=session_token, case_id=case_id)
        self.key_provider.revoke_key(case_id, key_id)

        if self.audit_logger:
            self.audit_logger.log_event(
                action="case.key_revoked",
                principal_id=principal_id,
                scope=case_id,
                result="SUCCESS",
                metadata={"key_id": key_id},
            )

    def rotate_case_key(
        self,
        case_id: str,
        principal_id: str,
        session_token: Optional[str] = None,
    ) -> CaseKeyContext:
        """Rotate the active case encryption key to a new version (FR-75-08, E75-15)."""
        self._verify_caller_authorization("key.rotate", principal_id, session_token=session_token, case_id=case_id)
        new_ctx = self.key_provider.rotate_key(case_id)

        if self.audit_logger:
            self.audit_logger.log_event(
                action="case.key_rotated",
                principal_id=principal_id,
                scope=case_id,
                result="SUCCESS",
                metadata={"key_id": new_ctx.key_id, "key_version": new_ctx.key_version},
            )
        return new_ctx

    def destroy_case_key(
        self,
        case_id: str,
        key_id: str,
        principal_id: str,
        session_token: Optional[str] = None,
    ) -> None:
        """Destroy a case encryption key to achieve cryptographic erasure (FR-74-11)."""
        self._verify_caller_authorization("key.destroy", principal_id, session_token=session_token, case_id=case_id)
        self.key_provider.destroy_key(case_id, key_id)

        if self.audit_logger:
            self.audit_logger.log_event(
                action="case.key_destroyed",
                principal_id=principal_id,
                scope=case_id,
                result="SUCCESS",
                metadata={"key_id": key_id},
            )

    def delete_artifact(
        self,
        case_id: str,
        artifact_id: str,
        principal_id: str,
        session_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Safely delete an artifact envelope from storage."""
        self._verify_caller_authorization("artifact.delete", principal_id, session_token=session_token, case_id=case_id)
        artifact_path = self.base_dir / case_id / f"{artifact_id}.enc.json"

        if not artifact_path.exists():
            return {"deleted": False, "status": "NOT_FOUND"}

        if self.lifecycle_manager:
            return self.lifecycle_manager.safe_delete_artifact(
                target_path=artifact_path,
                caller_principal=principal_id,
                allowed_staging_prefix=self.base_dir,
            )

        artifact_path.unlink()
        return {"deleted": True, "status": "LOGICAL_DELETE_SUCCESS"}
