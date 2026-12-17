#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Secure Human Review Runtime — Identity, MFA, ABAC & Decision Provenance.

Core security engine for Phase 7 (PH-07) human review governance under
PGSM v1.0.0 and PROF-TZ-0069.md.

Key Components:
1. WindowsLocalIdentityBackend & SyntheticIdentityBackend
2. WindowsDPAPISecretStorage & SyntheticSecretStorage
3. MFARuntime (RFC 6238 TOTP with replay protection & lockout)
4. ABACPolicyEngine (Default-deny with 10 evaluation attributes)
5. ReviewSessionManager (Bounded, revocable sessions with principal binding)
6. DecisionProvenanceEngine (Evidence referential integrity & state transitions)
7. SecurityAuditLogger (Tamper-evident HMAC-SHA256 chaining & secret redaction)
8. SecureWorkbenchAdapter (Security guard for SyntheticHumanReviewWorkbench)

Operating Invariants:
- LOCAL-FIRST / FAIL-CLOSED / MODE-B (0 network sockets, 0 cloud calls)
- Zero real data I/O (REAL_CONTENT_ACCESS: DENIED)
- production_methods_activated = 0
"""

from __future__ import annotations

import base64
import copy
import ctypes
import datetime
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import struct
import sys
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

if sys.platform == "win32":
    import ctypes.wintypes  # type: ignore


# ---------------------------------------------------------------------------
# Exceptions Hierarchy
# ---------------------------------------------------------------------------

class SecurityRuntimeError(Exception):
    """Base exception for all security runtime failures."""

    def __init__(self, message: str, code: str = "SECURITY_RUNTIME_ERROR"):
        super().__init__(message)
        self.message = message
        self.code = code


class AuthenticationError(SecurityRuntimeError):
    """Raised when identity verification fails."""

    def __init__(self, message: str, code: str = "AUTHENTICATION_DENIED"):
        super().__init__(message, code)


class MFAError(SecurityRuntimeError):
    """Raised when multi-factor authentication fails."""

    def __init__(self, message: str, code: str = "MFA_DENIED"):
        super().__init__(message, code)


class ABACDeniedError(SecurityRuntimeError):
    """Raised when ABAC policy evaluates to DENY."""

    def __init__(self, message: str, code: str = "ABAC_ACCESS_DENIED"):
        super().__init__(message, code)


class SessionError(SecurityRuntimeError):
    """Raised when session verification fails."""

    def __init__(self, message: str, code: str = "SESSION_DENIED"):
        super().__init__(message, code)


class DecisionProvenanceError(SecurityRuntimeError):
    """Raised when review decision provenance or evidence reference is invalid."""

    def __init__(self, message: str, code: str = "DECISION_PROVENANCE_ERROR"):
        super().__init__(message, code)


class AuditTamperingError(SecurityRuntimeError):
    """Raised when audit log tampering or verification error occurs."""

    def __init__(self, message: str, code: str = "AUDIT_TAMPERING_DETECTED"):
        super().__init__(message, code)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class PrincipalIdentity:
    """Authenticated human or system principal."""
    principal_id: str
    os_identity_verified: bool
    identity_backend: str  # "WINDOWS_LOCAL" or "SYNTHETIC_TEST"
    session_identity_bound: bool = True
    is_synthetic: bool = False
    # Raw OS username kept only in-memory, NEVER serialized in public dicts
    _raw_os_account: Optional[str] = field(default=None, repr=False)

    def to_public_dict(self) -> Dict[str, Any]:
        """Return public representation without leaking Windows usernames."""
        return {
            "principal_id": self.principal_id,
            "os_identity_verified": self.os_identity_verified,
            "identity_backend": self.identity_backend,
            "session_identity_bound": self.session_identity_bound,
            "is_synthetic": self.is_synthetic,
        }


@dataclass
class ReviewerEnrollment:
    """Enrollment record binding an OS principal to a reviewer role."""
    enrollment_id: str
    principal_id: str
    role: str  # "REVIEWER", "OWNER", "AUDITOR"
    allowed_scopes: List[str]
    enrolled_at: str
    expires_at: str
    is_revoked: bool = False
    qualification_ref: Optional[str] = None
    attestation_status: str = "NOT_ASSESSED"

    def is_active(self, now_iso: Optional[str] = None) -> bool:
        if self.is_revoked:
            return False
        now_str = now_iso or datetime.datetime.now(datetime.timezone.utc).isoformat()
        return self.expires_at > now_str


@dataclass
class ReviewSession:
    """Bounded, authenticated review session."""
    session_id: str
    principal_id: str
    role: str
    auth_method: str
    mfa_verified: bool
    scope: str
    processing_mode: str  # "SYNTHETIC" or "REAL"
    created_at: str
    expires_at: str
    revoked: bool = False

    def is_valid(self, now_epoch: Optional[float] = None) -> bool:
        if self.revoked:
            return False
        cur_epoch = now_epoch if now_epoch is not None else time.time()
        # Parse expires_at ISO
        try:
            exp_dt = datetime.datetime.fromisoformat(self.expires_at)
            return cur_epoch < exp_dt.timestamp()
        except Exception:
            return False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ABACRequest:
    """Mandatory attributes required for every ABAC decision evaluation."""
    principal_id: str
    role: str
    action: str
    resource_type: str
    resource_id: str
    processing_mode: str
    authorization_scope: str
    purpose: str
    session_status: str
    expiry_status: str
    client_ip: str = "127.0.0.1"
    environment: str = "LOCAL_OFFLINE"
    resource_mode: Optional[str] = None

    def validate_completeness(self) -> None:
        """Enforce that no mandatory attribute is empty or missing."""
        attrs = [
            ("principal_id", self.principal_id),
            ("role", self.role),
            ("action", self.action),
            ("resource_type", self.resource_type),
            ("resource_id", self.resource_id),
            ("processing_mode", self.processing_mode),
            ("authorization_scope", self.authorization_scope),
            ("purpose", self.purpose),
            ("session_status", self.session_status),
            ("expiry_status", self.expiry_status),
            ("client_ip", self.client_ip),
            ("environment", self.environment),
        ]
        for name, val in attrs:
            if val is None or not str(val).strip():
                raise ABACDeniedError(
                    f"Mandatory ABAC attribute '{name}' is missing or empty",
                    code="DENY_MISSING_ABAC_ATTRIBUTE",
                )


# ---------------------------------------------------------------------------
# 1. Identity Backends
# ---------------------------------------------------------------------------

class WindowsLocalIdentityBackend:
    """Native Windows Security API identity provider querying effective kernel access tokens."""

    def __init__(self, salt: str = "PsychoPassport:OS_SID:v1", allow_impersonation: bool = False):
        self.salt = salt
        self.allow_impersonation = allow_impersonation

    def _get_effective_token_sid(self) -> Tuple[str, str]:
        """Query kernel access token (thread impersonation token or process token)
        and return (sid_str, raw_username).
        """
        if sys.platform != "win32":
            raise AuthenticationError(
                "WindowsLocalIdentityBackend requires win32 platform",
                code="DENIED_OS_IDENTITY_UNAVAILABLE",
            )

        advapi32 = ctypes.windll.advapi32  # type: ignore
        kernel32 = ctypes.windll.kernel32  # type: ignore

        # 0. Check OS identity availability (E69-03)
        buf_size = ctypes.wintypes.DWORD(256)
        buf = ctypes.create_unicode_buffer(buf_size.value)
        if not advapi32.GetUserNameW(buf, ctypes.byref(buf_size)):
            raise AuthenticationError(
                "advapi32.GetUserNameW failed to retrieve Windows username",
                code="DENIED_OS_IDENTITY_UNAVAILABLE",
            )
        if not buf.value:
            raise AuthenticationError(
                "Windows username is empty",
                code="DENIED_OS_IDENTITY_UNAVAILABLE",
            )

        kernel32.GetCurrentThread.restype = ctypes.wintypes.HANDLE
        kernel32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
        advapi32.OpenThreadToken.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.wintypes.DWORD,
            ctypes.wintypes.BOOL,
            ctypes.POINTER(ctypes.wintypes.HANDLE),
        ]
        advapi32.OpenThreadToken.restype = ctypes.wintypes.BOOL
        advapi32.OpenProcessToken.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.wintypes.DWORD,
            ctypes.POINTER(ctypes.wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = ctypes.wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.wintypes.LPWSTR),
        ]
        advapi32.ConvertSidToStringSidW.restype = ctypes.wintypes.BOOL

        TOKEN_QUERY = 0x0008
        TokenUser = 1
        ERROR_NO_TOKEN = 1008

        h_token = ctypes.wintypes.HANDLE()
        # 1. Try thread token first (impersonated context)
        if advapi32.OpenThreadToken(kernel32.GetCurrentThread(), TOKEN_QUERY, True, ctypes.byref(h_token)):
            if not self.allow_impersonation:
                kernel32.CloseHandle(h_token)
                raise AuthenticationError(
                    "Impersonated thread security token detected and rejected (E70-06)",
                    code="DENIED_IMPERSONATION_DETECTED",
                )
        else:
            err = kernel32.GetLastError()
            if err != ERROR_NO_TOKEN:
                raise AuthenticationError(
                    f"OpenThreadToken failed with error {err}",
                    code="DENIED_TOKEN_LOOKUP_FAILED",
                )
            # Fall back to process token
            if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(h_token)):
                err = kernel32.GetLastError()
                raise AuthenticationError(
                    f"OpenProcessToken failed with error {err} (E70-05)",
                    code="DENIED_TOKEN_LOOKUP_FAILED",
                )

        try:
            # Probe TokenUser buffer size
            buf_size = ctypes.wintypes.DWORD(0)
            advapi32.GetTokenInformation(h_token, TokenUser, None, 0, ctypes.byref(buf_size))
            if buf_size.value == 0:
                raise AuthenticationError(
                    "GetTokenInformation failed to query buffer size",
                    code="DENIED_TOKEN_LOOKUP_FAILED",
                )

            buf = ctypes.create_string_buffer(buf_size.value)
            if not advapi32.GetTokenInformation(h_token, TokenUser, buf, buf_size, ctypes.byref(buf_size)):
                err = kernel32.GetLastError()
                raise AuthenticationError(
                    f"GetTokenInformation failed with error {err}",
                    code="DENIED_TOKEN_LOOKUP_FAILED",
                )

            p_sid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents
            str_sid = ctypes.wintypes.LPWSTR()
            if not advapi32.ConvertSidToStringSidW(ctypes.c_void_p(p_sid.value), ctypes.byref(str_sid)):
                err = kernel32.GetLastError()
                raise AuthenticationError(
                    f"ConvertSidToStringSidW failed with error {err}",
                    code="DENIED_SID_CONVERSION_FAILED",
                )
            sid_str = str_sid.value
            kernel32.LocalFree(str_sid)

            # Resolve account name from token SID
            name_size = ctypes.wintypes.DWORD(0)
            domain_size = ctypes.wintypes.DWORD(0)
            snu = ctypes.wintypes.DWORD(0)
            advapi32.LookupAccountSidW(
                None, ctypes.c_void_p(p_sid.value), None, ctypes.byref(name_size),
                None, ctypes.byref(domain_size), ctypes.byref(snu),
            )
            raw_username = "unknown"
            if name_size.value > 0:
                name_buf = ctypes.create_unicode_buffer(name_size.value)
                domain_buf = ctypes.create_unicode_buffer(domain_size.value)
                if advapi32.LookupAccountSidW(
                    None, ctypes.c_void_p(p_sid.value), name_buf, ctypes.byref(name_size),
                    domain_buf, ctypes.byref(domain_size), ctypes.byref(snu),
                ):
                    raw_username = name_buf.value

            return sid_str, raw_username
        finally:
            kernel32.CloseHandle(h_token)

    def get_current_principal(self, caller_supplied_username: Optional[str] = None) -> PrincipalIdentity:
        """Query kernel access token for effective user SID without trusting CLI/caller args."""
        if caller_supplied_username is not None:
            # Reject caller-supplied identity string (INV-70-07 / E70-04)
            raise AuthenticationError(
                "Caller-supplied username is rejected as proof of identity (INV-70-07 / E70-04)",
                code="DENIED_CALLER_SUPPLIED_IDENTITY",
            )

        sid_str, raw_username = self._get_effective_token_sid()
        seed = f"{self.salt}:{sid_str}".encode("utf-8")
        opaque_id = f"prin_win_{hashlib.sha256(seed).hexdigest()[:24]}"

        return PrincipalIdentity(
            principal_id=opaque_id,
            os_identity_verified=True,
            identity_backend="WINDOWS_LOCAL",
            session_identity_bound=True,
            is_synthetic=False,
            _raw_os_account=raw_username,
        )


class SyntheticIdentityBackend:
    """Isolated synthetic identity provider for automated test suites."""

    def __init__(self, mode: str = "TEST"):
        self.mode = mode
        self._identities: Dict[str, PrincipalIdentity] = {}

    def register_synthetic_principal(
        self,
        name: str,
        principal_id: Optional[str] = None,
    ) -> PrincipalIdentity:
        """Register a synthetic reviewer or owner principal for testing."""
        if self.mode == "LIVE":
            raise SecurityRuntimeError(
                "Synthetic identity provider cannot be used in LIVE mode",
                code="REJECT_TEST_SECRET_IN_LIVE_MODE",
            )
        pid = principal_id or f"prin_synth_{hashlib.sha256(name.encode('utf-8')).hexdigest()[:24]}"
        ident = PrincipalIdentity(
            principal_id=pid,
            os_identity_verified=True,  # Verified for synthetic context
            identity_backend="SYNTHETIC_TEST",
            session_identity_bound=True,
            is_synthetic=True,
            _raw_os_account=name,
        )
        self._identities[pid] = ident
        return ident

    def get_principal(self, principal_id: str) -> PrincipalIdentity:
        if self.mode == "LIVE":
            raise SecurityRuntimeError(
                "Synthetic identities are prohibited in LIVE mode",
                code="REJECT_TEST_SECRET_IN_LIVE_MODE",
            )
        if principal_id not in self._identities:
            raise AuthenticationError(
                f"Synthetic principal '{principal_id}' not found",
                code="AUTHENTICATION_DENIED_UNKNOWN_PRINCIPAL",
            )
        return self._identities[principal_id]


# ---------------------------------------------------------------------------
# 2. Protected Secret Storage (Windows DPAPI)
# ---------------------------------------------------------------------------

class WindowsDPAPISecretStorage:
    """OS-backed cryptographic secret storage using Windows DPAPI (CryptProtectData)."""

    def __init__(self, storage_dir: pathlib.Path, entropy: bytes = b"PsychoPassportSecretSalt"):
        self.storage_dir = storage_dir
        self.entropy = entropy
        self.storage_dir.mkdir(parents=True, exist_ok=True)

    def protect_bytes(self, secret: bytes) -> bytes:
        """Encrypt secret bytes with user-bound Windows DPAPI."""
        if sys.platform != "win32":
            raise SecurityRuntimeError("DPAPI requires win32", code="DPAPI_UNAVAILABLE")

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.windll.crypt32  # type: ignore
        kernel32 = ctypes.windll.kernel32  # type: ignore

        CryptProtectData = crypt32.CryptProtectData
        CryptProtectData.argtypes = [
            ctypes.POINTER(DATA_BLOB), ctypes.wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
            ctypes.c_void_p, ctypes.c_void_p, ctypes.wintypes.DWORD, ctypes.POINTER(DATA_BLOB)
        ]
        CryptProtectData.restype = ctypes.wintypes.BOOL

        data_in = DATA_BLOB(len(secret), ctypes.cast(ctypes.create_string_buffer(secret), ctypes.POINTER(ctypes.c_char)))
        entropy_blob = DATA_BLOB(len(self.entropy), ctypes.cast(ctypes.create_string_buffer(self.entropy), ctypes.POINTER(ctypes.c_char)))
        data_out = DATA_BLOB()

        # CRYPTPROTECT_UI_FORBIDDEN = 0x1
        if not CryptProtectData(ctypes.byref(data_in), "PsychoPassportMFA", ctypes.byref(entropy_blob), None, None, 0x1, ctypes.byref(data_out)):
            raise SecurityRuntimeError("CryptProtectData failed", code="DPAPI_PROTECT_FAILED")

        cipher = ctypes.string_at(data_out.pbData, data_out.cbData)
        kernel32.LocalFree(data_out.pbData)
        return cipher

    def unprotect_bytes(self, cipher: bytes) -> bytes:
        """Decrypt secret bytes with user-bound Windows DPAPI."""
        if sys.platform != "win32":
            raise SecurityRuntimeError("DPAPI requires win32", code="DPAPI_UNAVAILABLE")

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.windll.crypt32  # type: ignore
        kernel32 = ctypes.windll.kernel32  # type: ignore

        CryptUnprotectData = crypt32.CryptUnprotectData
        CryptUnprotectData.argtypes = [
            ctypes.POINTER(DATA_BLOB), ctypes.POINTER(ctypes.wintypes.LPWSTR), ctypes.POINTER(DATA_BLOB),
            ctypes.c_void_p, ctypes.c_void_p, ctypes.wintypes.DWORD, ctypes.POINTER(DATA_BLOB)
        ]
        CryptUnprotectData.restype = ctypes.wintypes.BOOL

        data_in = DATA_BLOB(len(cipher), ctypes.cast(ctypes.create_string_buffer(cipher), ctypes.POINTER(ctypes.c_char)))
        entropy_blob = DATA_BLOB(len(self.entropy), ctypes.cast(ctypes.create_string_buffer(self.entropy), ctypes.POINTER(ctypes.c_char)))
        data_out = DATA_BLOB()

        if not CryptUnprotectData(ctypes.byref(data_in), None, ctypes.byref(entropy_blob), None, None, 0x1, ctypes.byref(data_out)):
            raise SecurityRuntimeError("CryptUnprotectData failed", code="DPAPI_UNPROTECT_FAILED")

        plain = ctypes.string_at(data_out.pbData, data_out.cbData)
        kernel32.LocalFree(data_out.pbData)
        return plain

    def store_secret(self, key_name: str, secret_bytes: bytes, allow_plaintext: bool = False) -> pathlib.Path:
        """Store secret encrypted on disk. Rejects plaintext storage unconditionally."""
        if allow_plaintext:
            raise SecurityRuntimeError(
                "Plaintext secret storage is strictly prohibited (INV-69-07)",
                code="REJECT_INSECURE_STORAGE",
            )
        encrypted_blob = self.protect_bytes(secret_bytes)
        target_file = self.storage_dir / f"{key_name}.dpapi.bin"
        target_file.write_bytes(encrypted_blob)
        return target_file

    def load_secret(self, key_name: str) -> bytes:
        """Read and decrypt stored secret."""
        target_file = self.storage_dir / f"{key_name}.dpapi.bin"
        if not target_file.is_file():
            raise SecurityRuntimeError(f"Secret file '{key_name}' not found", code="SECRET_NOT_FOUND")
        cipher = target_file.read_bytes()
        return self.unprotect_bytes(cipher)


class SyntheticSecretStorage:
    """In-memory encrypted mock secret storage for test environments."""

    def __init__(self, mode: str = "TEST"):
        self.mode = mode
        self._vault: Dict[str, bytes] = {}

    def store_secret(self, key_name: str, secret_bytes: bytes, allow_plaintext: bool = False) -> str:
        if self.mode == "LIVE":
            raise SecurityRuntimeError(
                "Synthetic secret storage is prohibited in LIVE mode",
                code="REJECT_TEST_SECRET_IN_LIVE_MODE",
            )
        if allow_plaintext:
            raise SecurityRuntimeError(
                "Plaintext secret storage is prohibited (INV-69-07)",
                code="REJECT_INSECURE_STORAGE",
            )
        # Obfuscate in memory with XOR mask to prevent accidental heap inspection
        mask = secrets.token_bytes(len(secret_bytes))
        masked = bytes(b ^ m for b, m in zip(secret_bytes, mask))
        self._vault[key_name] = mask + masked
        return f"vault://{key_name}"

    def load_secret(self, key_name: str) -> bytes:
        if self.mode == "LIVE":
            raise SecurityRuntimeError(
                "Synthetic secret storage is prohibited in LIVE mode",
                code="REJECT_TEST_SECRET_IN_LIVE_MODE",
            )
        if key_name not in self._vault:
            raise SecurityRuntimeError(f"Secret '{key_name}' not found", code="SECRET_NOT_FOUND")
        stored = self._vault[key_name]
        half = len(stored) // 2
        mask = stored[:half]
        masked = stored[half:]
        return bytes(b ^ m for b, m in zip(masked, mask))


# ---------------------------------------------------------------------------
# 3. Multi-Factor Authentication (RFC 6238 TOTP)
# ---------------------------------------------------------------------------

class MFARuntime:
    """RFC 6238 TOTP Multi-Factor Authentication runtime with replay & lockout protections."""

    def __init__(
        self,
        secret_storage: Any,
        time_step: int = 30,
        digits: int = 6,
        max_failed_attempts: int = 3,
        lockout_duration_seconds: int = 300,
        replay_cache_dir: Optional[pathlib.Path] = None,
    ):
        self.secret_storage = secret_storage
        self.time_step = time_step
        self.digits = digits
        self.max_failed_attempts = max_failed_attempts
        self.lockout_duration = lockout_duration_seconds
        self.replay_cache_dir = pathlib.Path(replay_cache_dir) if replay_cache_dir else None
        if self.replay_cache_dir:
            self.replay_cache_dir.mkdir(parents=True, exist_ok=True)

        # In-memory tracking of security counters
        self._failed_attempts: Dict[str, int] = {}
        self._lockout_until: Dict[str, float] = {}
        self._used_time_steps: Dict[str, Set[int]] = {}  # principal_id -> set of used step counters
        self._enrolled_seeds: Dict[str, str] = {}  # principal_id -> base32 seed
        self._revoked_principals: Set[str] = set()

    def _validate_principal_path_safe(self, principal_id: str) -> None:
        """Validate principal ID does not contain path traversal sequences (E71-04)."""
        if not re.match(r"^[a-zA-Z0-9_\-]+$", principal_id) or ".." in principal_id or "/" in principal_id or "\\" in principal_id:
            raise MFAError(
                f"Invalid or unsafe principal_id format: '{principal_id}' (E71-04)",
                code="DENY_PATH_ESCAPE",
            )

    def _get_persistent_used_steps(self, principal_id: str) -> Set[int]:
        """Read persisted used time steps from disk replay cache."""
        steps: Set[int] = set()
        if self.replay_cache_dir:
            self._validate_principal_path_safe(principal_id)
            cache_file = self.replay_cache_dir / f"mfa_replay_{principal_id}.json"
            if cache_file.is_file():
                try:
                    content = cache_file.read_text(encoding="utf-8")
                    data = json.loads(content)
                    if not isinstance(data, dict) or "used_steps" not in data:
                        raise ValueError("Invalid structure")
                    steps.update(data.get("used_steps", []))
                except Exception as e:
                    # E71-03: Corrupted replay cache must fail closed!
                    raise MFAError(
                        f"MFA replay cache file corrupted for '{principal_id}': {e} (E71-03)",
                        code="FAIL_CLOSED",
                    )
            # Also check any lock markers created during atomic reservation
            for p in self.replay_cache_dir.glob(f"step_{principal_id}_*.lock"):
                try:
                    s_str = p.stem.split("_")[-1]
                    steps.add(int(s_str))
                except (ValueError, IndexError):
                    pass
        return steps

    def _reserve_step_atomically(self, principal_id: str, step: int) -> None:
        """Atomically reserve a time step across processes via kernel-enforced O_CREAT | O_EXCL (E71-01)."""
        if not self.replay_cache_dir:
            return
        self._validate_principal_path_safe(principal_id)
        step_marker = self.replay_cache_dir / f"step_{principal_id}_{step}.lock"
        try:
            fd = os.open(str(step_marker), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
        except FileExistsError:
            raise MFAError(
                f"Concurrent or replayed TOTP token detected for step {step} (E71-01)",
                code="DENY_MFA_REPLAY_DETECTED",
            )
        except OSError as e:
            raise MFAError(f"Failed to reserve time step atomically: {e}", code="FAIL_CLOSED")

    def _record_persistent_used_step(self, principal_id: str, step: int) -> None:
        """Atomically persist a used time step to disk replay cache."""
        if self.replay_cache_dir:
            self._validate_principal_path_safe(principal_id)
            cache_file = self.replay_cache_dir / f"mfa_replay_{principal_id}.json"
            existing = self._get_persistent_used_steps(principal_id)
            existing.add(step)
            tmp_file = self.replay_cache_dir / f"mfa_replay_{principal_id}.tmp_{os.getpid()}_{secrets.token_hex(4)}"
            tmp_file.write_text(json.dumps({"used_steps": sorted(list(existing))}), encoding="utf-8")
            os.replace(str(tmp_file), str(cache_file))

    def enroll_mfa(self, principal_id: str, custom_seed_base32: Optional[str] = None) -> str:
        """Enroll principal with a cryptographically secure TOTP secret seed."""
        self._validate_principal_path_safe(principal_id)
        if principal_id in self._revoked_principals:
            raise MFAError(
                f"Principal '{principal_id}' has been revoked and cannot enroll MFA",
                code="DENY_MFA_REVOKED",
            )
        if custom_seed_base32:
            seed_b32 = custom_seed_base32.upper()
        else:
            raw_bytes = secrets.token_bytes(20)
            seed_b32 = base64.b32encode(raw_bytes).decode("ascii")

        # Persist via protected secret storage
        self.secret_storage.store_secret(f"mfa_{principal_id}", seed_b32.encode("ascii"))
        self._enrolled_seeds[principal_id] = seed_b32
        self._used_time_steps[principal_id] = set()
        self._failed_attempts[principal_id] = 0
        return seed_b32

    def generate_totp_code(self, seed_base32: str, timestamp: Optional[int] = None) -> str:
        """Compute standard RFC 6238 TOTP code."""
        t = timestamp if timestamp is not None else int(time.time())
        step = t // self.time_step
        secret_bytes = base64.b32decode(seed_base32.upper(), casefold=True)
        msg = struct.pack(">Q", step)
        digest = hmac.new(secret_bytes, msg, hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** self.digits)
        return f"{code_int:0{self.digits}d}"

    def verify_challenge(
        self,
        principal_id: str,
        code: str,
        timestamp: Optional[int] = None,
    ) -> bool:
        """Verify MFA code with drift bounds, replay prevention, and brute-force lockout."""
        self._validate_principal_path_safe(principal_id)
        cur_time = timestamp if timestamp is not None else int(time.time())

        # 1. Check revocation
        if principal_id in self._revoked_principals:
            raise MFAError(f"Principal '{principal_id}' is revoked", code="DENY_MFA_REVOKED")

        # 2. Check lockout
        if principal_id in self._lockout_until:
            if cur_time < self._lockout_until[principal_id]:
                raise MFAError(
                    f"Principal '{principal_id}' is locked out due to excessive failed attempts",
                    code="RATE_LIMIT_OR_LOCK",
                )
            else:
                # Lockout expired, reset counter
                del self._lockout_until[principal_id]
                self._failed_attempts[principal_id] = 0

        # 3. Check enrollment
        seed_b32 = self._enrolled_seeds.get(principal_id)
        if not seed_b32:
            try:
                raw = self.secret_storage.load_secret(f"mfa_{principal_id}")
                seed_b32 = raw.decode("ascii")
                self._enrolled_seeds[principal_id] = seed_b32
            except Exception as e:
                raise MFAError(
                    f"No MFA enrollment found for principal '{principal_id}': {e}",
                    code="DENY_MFA_NOT_ENROLLED",
                )

        # 4. Evaluate time window: current step, step - 1, step + 1 (drift +/- 1)
        cur_step = cur_time // self.time_step
        steps_to_check = [cur_step, cur_step - 1, cur_step + 1]

        matched_step = None
        for s in steps_to_check:
            expected_code = self.generate_totp_code(seed_b32, timestamp=s * self.time_step)
            if hmac.compare_digest(code.strip(), expected_code):
                matched_step = s
                break

        if matched_step is None:
            # Failed attempt accounting
            fails = self._failed_attempts.get(principal_id, 0) + 1
            self._failed_attempts[principal_id] = fails
            if fails >= self.max_failed_attempts:
                self._lockout_until[principal_id] = cur_time + self.lockout_duration
                raise MFAError(
                    f"Principal '{principal_id}' locked out after {fails} failed MFA attempts",
                    code="RATE_LIMIT_OR_LOCK",
                )
            raise MFAError("Invalid MFA TOTP token", code="DENY_INVALID_MFA_TOKEN")

        # 5. Check replay protection: step already used in memory or persistent cache?
        used_steps = self._used_time_steps.setdefault(principal_id, set())
        persistent_steps = self._get_persistent_used_steps(principal_id)
        all_used_steps = used_steps | persistent_steps

        if matched_step in all_used_steps:
            raise MFAError(
                f"Replayed TOTP token detected for step {matched_step} (E70-09 / E70-10)",
                code="DENY_MFA_REPLAY_DETECTED",
            )

        # Atomically reserve time-step marker to prevent concurrent process race (E71-01)
        self._reserve_step_atomically(principal_id, matched_step)

        # Record step as used in memory and on disk
        used_steps.add(matched_step)
        self._record_persistent_used_step(principal_id, matched_step)

        # Clean older steps to bound memory
        self._used_time_steps[principal_id] = {s for s in used_steps if s >= cur_step - 10}
        # Reset failed attempts
        self._failed_attempts[principal_id] = 0
        return True

    def revoke_mfa(self, principal_id: str) -> None:
        """Revoke MFA enrollment for a principal."""
        self._validate_principal_path_safe(principal_id)
        self._revoked_principals.add(principal_id)
        if principal_id in self._enrolled_seeds:
            del self._enrolled_seeds[principal_id]
        if principal_id in self._used_time_steps:
            del self._used_time_steps[principal_id]


# ---------------------------------------------------------------------------
# 4. Attribute-Based Access Control (ABAC) Policy Engine
# ---------------------------------------------------------------------------

class ABACPolicyEngine:
    """Default-deny ABAC policy engine enforcing 10 mandatory attributes."""

    ALLOWED_ROLES = {"OWNER", "REVIEWER", "AUDITOR", "SYSTEM_AGENT"}
    ALLOWED_ACTIONS = {
        "review.prepare",
        "review.read",
        "review.validate",
        "review.record",
        "review.status",
        "review.revoke",
    }
    ALLOWED_RESOURCE_TYPES = {"REVIEW_PACKET", "EVIDENCE_ANCHOR", "REVIEW_DECISION", "SESSION"}

    def __init__(self, mode: str = "SYNTHETIC"):
        self.mode = mode
        self._explicit_grants: List[Dict[str, Any]] = []

    def add_grant(
        self,
        principal_id: str,
        role: str,
        allowed_actions: List[str],
        allowed_scope: str,
        processing_mode: str = "SYNTHETIC",
    ) -> None:
        """Register an explicit ABAC permission grant."""
        self._explicit_grants.append({
            "principal_id": principal_id,
            "role": role,
            "allowed_actions": set(allowed_actions),
            "allowed_scope": allowed_scope,
            "processing_mode": processing_mode,
        })

    def evaluate(self, request: ABACRequest) -> bool:
        """Evaluate request against default-deny ABAC invariants."""
        # 1. Attribute completeness check (Missing attribute -> DENY)
        request.validate_completeness()

        # 2. Invariant: Real data access is strictly prohibited in Phase 7
        if request.processing_mode == "REAL":
            raise ABACDeniedError(
                "Access to REAL private data is strictly prohibited in Phase 7 (INV-69-03)",
                code="DENY_REAL_CONTENT_ACCESS_PROHIBITED",
            )

        # 3. Check client_ip in local offline environment (FR-70-06 / E70-12)
        if request.environment in ("LOCAL_OFFLINE", "LOCAL", "OFFLINE"):
            if request.client_ip not in ("127.0.0.1", "::1", "localhost"):
                raise ABACDeniedError(
                    f"Fabricated or remote client_ip '{request.client_ip}' rejected in local offline runtime (E70-12)",
                    code="DENY_INVALID_CLIENT_IP",
                )

        # 4. Check resource_mode scope matching (E70-11)
        if request.resource_mode and request.resource_mode != request.processing_mode:
            raise ABACDeniedError(
                f"Resource mode mismatch: resource '{request.resource_mode}' != processing '{request.processing_mode}' (E70-11)",
                code="DENY_RESOURCE_SCOPE_MISMATCH",
            )

        # 5. Invariant: Session must be ACTIVE and NOT expired
        if request.session_status != "ACTIVE":
            raise ABACDeniedError(
                f"Session status '{request.session_status}' is not ACTIVE",
                code="DENY_SESSION_INACTIVE",
            )
        if request.expiry_status != "VALID":
            raise ABACDeniedError(
                f"Session expiry status '{request.expiry_status}' is not VALID",
                code="DENY_SESSION_EXPIRED",
            )

        # 6. Role-Action Separation Invariants:
        # 6a. SYSTEM_AGENT can NEVER record human decisions (INV-69-15)
        if request.role == "SYSTEM_AGENT" and request.action == "review.record":
            raise ABACDeniedError(
                "Automated system agents are strictly prohibited from submitting human review decisions (INV-69-15)",
                code="DENY_AGENT_DECISION_PROHIBITED",
            )

        # 6b. OWNER cannot sign off as an independent reviewer (INV-69-16)
        if request.role == "OWNER" and request.action == "review.record":
            raise ABACDeniedError(
                "Project Owner is not an independent reviewer and cannot record review decisions (INV-69-16)",
                code="DENY_OWNER_NOT_INDEPENDENT_REVIEWER",
            )

        # 6c. AUDITOR can only execute read-only actions (status, validate)
        if request.role == "AUDITOR" and request.action not in {"review.status", "review.validate"}:
            raise ABACDeniedError(
                f"Auditor role cannot perform action '{request.action}'",
                code="DENY_UNAUTHORIZED_ROLE",
            )

        # 7. Check against explicit grants
        matched = False
        scope_mismatch = False
        for g in self._explicit_grants:
            if g["principal_id"] != request.principal_id:
                continue
            if g["role"] != request.role:
                continue
            if request.action not in g["allowed_actions"]:
                continue
            if g["allowed_scope"] != request.authorization_scope:
                scope_mismatch = True
                continue

            # Check synthetic to real promotion prevention (INV-69-14)
            if g["processing_mode"] == "SYNTHETIC" and request.processing_mode == "REAL":
                raise ABACDeniedError(
                    "Synthetic grant cannot be promoted to real data access (INV-69-14)",
                    code="DENY_SYNTHETIC_TO_REAL_PROMOTION",
                )

            matched = True
            break

        if not matched:
            if scope_mismatch:
                raise ABACDeniedError(
                    f"Invalid ABAC resource scope '{request.authorization_scope}' for principal '{request.principal_id}' (E70-11)",
                    code="DENY_INVALID_RESOURCE_SCOPE",
                )
            raise ABACDeniedError(
                f"No matching explicit ABAC grant for principal '{request.principal_id}' action '{request.action}'",
                code="DENY_NO_MATCHING_GRANT",
            )

        return True


# ---------------------------------------------------------------------------
# 5. Review Session Lifecycle Manager
# ---------------------------------------------------------------------------

class ReviewSessionManager:
    """Manages secure, bounded, revocable review sessions bound to verified OS principals."""

    def __init__(self, ttl_seconds: int = 1800):
        self.default_ttl = ttl_seconds
        self._sessions: Dict[str, ReviewSession] = {}
        self._revoked_sessions: Set[str] = set()
        self._revoked_principals: Set[str] = set()

    def create_session(
        self,
        principal: PrincipalIdentity,
        role: str,
        scope: str,
        mfa_verified: bool,
        processing_mode: str = "SYNTHETIC",
        ttl_seconds: Optional[int] = None,
    ) -> ReviewSession:
        """Create a new bounded review session for an authenticated principal."""
        if not principal.os_identity_verified:
            raise SessionError(
                "Cannot create session for unverified OS identity",
                code="DENIED_OS_IDENTITY_UNVERIFIED",
            )
        if not mfa_verified:
            raise SessionError(
                "Cannot create session without verified MFA factor",
                code="DENY_MFA_REQUIRED",
            )
        if principal.principal_id in self._revoked_principals:
            raise SessionError(
                f"Principal '{principal.principal_id}' is revoked",
                code="DENY_PRINCIPAL_REVOKED",
            )

        ttl = ttl_seconds or self.default_ttl
        now = datetime.datetime.now(datetime.timezone.utc)
        expires_at = now + datetime.timedelta(seconds=ttl)
        sess_id = f"ses_sec_{secrets.token_hex(16)}"

        session = ReviewSession(
            session_id=sess_id,
            principal_id=principal.principal_id,
            role=role,
            auth_method="OS_MFA_TOTP",
            mfa_verified=True,
            scope=scope,
            processing_mode=processing_mode,
            created_at=now.isoformat(),
            expires_at=expires_at.isoformat(),
            revoked=False,
        )
        self._sessions[sess_id] = session
        return session

    def validate_session(
        self,
        session_id: str,
        expected_principal_id: Optional[str] = None,
    ) -> ReviewSession:
        """Validate session status, expiration, and principal binding."""
        session = self._sessions.get(session_id)
        if not session:
            raise SessionError(f"Session '{session_id}' not found", code="DENY_SESSION_NOT_FOUND")

        if session.revoked or session_id in self._revoked_sessions:
            raise SessionError(f"Session '{session_id}' is revoked", code="DENY_SESSION_REVOKED")

        if session.principal_id in self._revoked_principals:
            raise SessionError(
                f"Principal '{session.principal_id}' is revoked",
                code="DENY_PRINCIPAL_REVOKED",
            )

        # Cross-principal session reuse check (INV-69-13)
        if expected_principal_id and session.principal_id != expected_principal_id:
            raise SessionError(
                f"Cross-principal session reuse detected: session bound to '{session.principal_id}' but called by '{expected_principal_id}' (INV-69-13)",
                code="DENY_CROSS_PRINCIPAL_SESSION_REUSE",
            )

        # Expiry check (INV-69-11)
        if not session.is_valid():
            raise SessionError(
                f"Session '{session_id}' has expired (INV-69-11)",
                code="DENY_SESSION_EXPIRED",
            )

        return session

    def revoke_session(self, session_id: str) -> None:
        """Revoke a specific session."""
        self._revoked_sessions.add(session_id)
        if session_id in self._sessions:
            self._sessions[session_id].revoked = True

    def revoke_principal(self, principal_id: str) -> None:
        """Revoke all sessions for a principal."""
        self._revoked_principals.add(principal_id)
        for s in self._sessions.values():
            if s.principal_id == principal_id:
                s.revoked = True
                self._revoked_sessions.add(s.session_id)


# ---------------------------------------------------------------------------
# 6. Decision Provenance & Evidence Binding Engine
# ---------------------------------------------------------------------------

class DecisionProvenanceEngine:
    """Validates review decision integrity, evidence lineage, and state transitions."""

    VALID_STATE_TRANSITIONS = {
        ("PENDING", "DECIDED"): True,
        ("DECIDED", "DECIDED"): False,  # Duplicate update rejected without version conflict
        ("FINAL", "DECIDED"): False,    # Post-finalization changes rejected
    }

    def validate_decision_submission(
        self,
        session: ReviewSession,
        packet_data: Dict[str, Any],
        decision_request: Dict[str, Any],
        existing_decisions: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Validate decision request before committing to decision store."""
        # 1. Verify caller role
        if session.role != "REVIEWER":
            raise DecisionProvenanceError(
                f"Role '{session.role}' cannot submit review decisions (only REVIEWER authorized)",
                code="DENY_UNAUTHORIZED_ROLE",
            )

        # 2. Check run-scoped provenance binding
        packet_run_id = packet_data.get("synthetic_run_id")
        dec_run_id = decision_request.get("synthetic_run_id")
        if dec_run_id and dec_run_id != packet_run_id:
            raise DecisionProvenanceError(
                f"Foreign run evidence detected: packet run '{packet_run_id}' != decision run '{dec_run_id}' (INV-69-18)",
                code="REJECT_FOREIGN_RUN_EVIDENCE",
            )

        # 3. Check known evidence anchors
        known_anchors = set(packet_data.get("known_evidence_anchors", []))
        # Also include any anchors found in grounded observations
        for obs in packet_data.get("grounded_observations", []):
            for ref in obs.get("evidence_refs", []):
                known_anchors.add(ref)

        decisions_list = decision_request.get("decisions", [])
        if not decisions_list:
            raise DecisionProvenanceError("Decision request contains zero decision items", code="REJECT_EMPTY_DECISIONS")

        # Track existing items in packet
        packet_items_map = {it["review_item_id"]: it for it in packet_data.get("review_items", [])}

        validated_decisions = []
        for dec in decisions_list:
            ritem_id = dec.get("review_item_id")
            if not ritem_id:
                raise DecisionProvenanceError("Decision item missing 'review_item_id'", code="REJECT_MISSING_ITEM_ID")

            if ritem_id not in packet_items_map:
                raise DecisionProvenanceError(
                    f"Review item '{ritem_id}' not found in target review packet",
                    code="REJECT_UNKNOWN_REVIEW_ITEM",
                )

            current_item = packet_items_map[ritem_id]
            current_status = current_item.get("status", "PENDING")

            # 4. Check evidence reference validity first (INV-69-17)
            ev_refs = dec.get("evidence_refs", [])
            if not ev_refs:
                raise DecisionProvenanceError(
                    f"Decision for item '{ritem_id}' has empty evidence_refs (INV-69-17)",
                    code="REJECT_MISSING_EVIDENCE_REFERENCE",
                )

            for ref in ev_refs:
                if ref not in known_anchors:
                    raise DecisionProvenanceError(
                        f"Evidence reference '{ref}' in item '{ritem_id}' does not exist in review packet (INV-69-17)",
                        code="REJECT_INVALID_EVIDENCE_REFERENCE",
                    )

            # 5. Check duplicate / state transition (INV-69-19)
            if current_status == "DECIDED":
                raise DecisionProvenanceError(
                    f"Duplicate decision for item '{ritem_id}': item is already DECIDED (INV-69-19)",
                    code="REJECT_DUPLICATE_DECISION",
                )

            # 6. Check timestamp validity
            eval_ts = dec.get("evaluation_timestamp")
            if eval_ts:
                try:
                    ev_dt = datetime.datetime.fromisoformat(eval_ts)
                    # Timestamp cannot be in the future (with 10s grace)
                    if ev_dt.timestamp() > time.time() + 10:
                        raise DecisionProvenanceError(
                            f"Decision timestamp '{eval_ts}' is in the future",
                            code="REJECT_FUTURE_TIMESTAMP",
                        )
                except Exception as e:
                    raise DecisionProvenanceError(f"Malformed evaluation timestamp: {e}", code="REJECT_MALFORMED_TIMESTAMP")

            validated_decisions.append(dec)

        return {
            "status": "PROVENANCE_VERIFIED",
            "reviewer_principal": session.principal_id,
            "session_id": session.session_id,
            "synthetic_run_id": packet_run_id,
            "decisions_count": len(validated_decisions),
        }


# ---------------------------------------------------------------------------
# 7. Tamper-Evident Security Audit Logger
# ---------------------------------------------------------------------------

class SecurityAuditLogger:
    """Tamper-evident append-only audit trail with HMAC-SHA256 hash chaining."""

    # Patterns to identify and redact sensitive tokens
    SENSITIVE_KEY_PATTERN = re.compile(
        r"(?i)(password|secret|totp_seed|token|mfa_seed|private_key|api_key|authorization|credential)"
    )
    SECRET_ASSIGN_PATTERN = re.compile(
        r"(?i)\b(password|secret|totp_seed|token|mfa_seed|private_key|api_key)\b\s*[:=]\s*['\"]?([^\s'\",}{]+)['\"]?"
    )
    TOTP_PATTERN = re.compile(r"\b([A-Z2-7]{16,32})\b")
    SESSION_PATTERN = re.compile(r"ses_sec_[a-f0-9]{32}")
    EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b")
    PHONE_PATTERN = re.compile(
        r"(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?)?\d{3,4}[-.\s]?\d{2,4}[-.\s]?\d{2,4}\b"
        r"|(?:\+\d{10,15}\b)"
        r"|(?:\b\d{3}[-.]\d{4}\b)"
    )

    SECRET_PATTERNS = [
        SECRET_ASSIGN_PATTERN,
        TOTP_PATTERN,
        SESSION_PATTERN,
    ]

    def __init__(self, log_path: pathlib.Path, signing_key: bytes, is_live_key_custody: bool = False):
        if not signing_key:
            raise AuditTamperingError("Audit signing key cannot be empty (E70-22)", code="DENY_PROTECTED_OPERATION")
        self.log_path = log_path
        self.signing_key = signing_key
        self.is_live_key_custody = is_live_key_custody
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._current_hash = "0" * 64
        self._init_or_load_head()

    def _init_or_load_head(self) -> None:
        """Load last entry hash if file exists, or initialize new chain."""
        if self.log_path.is_file():
            lines = [l.strip() for l in self.log_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            if lines:
                try:
                    last_obj = json.loads(lines[-1])
                    self._current_hash = last_obj.get("event_hash", "0" * 64)
                except Exception:
                    self._current_hash = "0" * 64

    @classmethod
    def _sanitize_string(cls, text: str) -> str:
        """Sanitize sensitive patterns from a string value."""
        text = cls.SESSION_PATTERN.sub("[REDACTED_SECRET]", text)
        text = cls.TOTP_PATTERN.sub("[REDACTED_SECRET]", text)
        text = cls.SECRET_ASSIGN_PATTERN.sub(r"\1 = [REDACTED_SECRET]", text)
        text = cls.EMAIL_PATTERN.sub("[REDACTED_EMAIL]", text)
        text = cls.PHONE_PATTERN.sub("[REDACTED_PHONE]", text)
        return text

    @classmethod
    def _deep_sanitize(cls, obj: Any) -> Any:
        """Recursively redact sensitive keys and values across dicts and lists."""
        if isinstance(obj, dict):
            res = {}
            for k, v in obj.items():
                if cls.SENSITIVE_KEY_PATTERN.search(str(k)):
                    res[k] = "[REDACTED_SECRET]"
                else:
                    res[k] = cls._deep_sanitize(v)
            return res
        elif isinstance(obj, list):
            return [cls._deep_sanitize(item) for item in obj]
        elif isinstance(obj, str):
            return cls._sanitize_string(obj)
        else:
            return obj

    def sanitize_event_data(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Deep redact all passwords, TOTP secrets, tokens, and PII from audit records."""
        return self._deep_sanitize(data)

    def log_event(
        self,
        action: str,
        principal_id: str,
        scope: str,
        result: str,
        error_code: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Record an audit event with chained cryptographic HMAC."""
        if not self.signing_key:
            raise AuditTamperingError("Audit signing key unavailable (E70-22)", code="DENY_PROTECTED_OPERATION")

        event_id = f"aud_{secrets.token_hex(16)}"
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        raw_payload = {
            "event_id": event_id,
            "timestamp": now_iso,
            "action": action,
            "principal_id": principal_id,
            "scope": scope,
            "result": result,
            "error_code": error_code,
            "metadata": metadata or {},
        }
        clean_payload = self.sanitize_event_data(raw_payload)

        # Compute HMAC over prev_hash + clean_payload
        canonical_msg = f"{self._current_hash}|{json.dumps(clean_payload, sort_keys=True, ensure_ascii=False)}"
        new_hash = hmac.new(self.signing_key, canonical_msg.encode("utf-8"), hashlib.sha256).hexdigest()

        record = {
            **clean_payload,
            "prev_hash": self._current_hash,
            "event_hash": new_hash,
        }

        # Append to log file
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

        self._current_hash = new_hash
        return record

    def get_event_count(self) -> int:
        """Count non-empty audit lines in file."""
        if not self.log_path.is_file():
            return 0
        return len([l for l in self.log_path.read_text(encoding="utf-8").splitlines() if l.strip()])

    def write_chain_head(self, head_path: pathlib.Path) -> Dict[str, Any]:
        """Anchor current head hash and event count into an external anchor file."""
        head_data = {
            "head_hash": self._current_hash,
            "event_count": self.get_event_count(),
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        head_path.parent.mkdir(parents=True, exist_ok=True)
        head_path.write_text(json.dumps(head_data, indent=2), encoding="utf-8")
        return head_data

    def verify_chain_with_anchor(self, head_path: pathlib.Path) -> Tuple[bool, Optional[str]]:
        """Verify unbroken chain AND anchor head / event count matching."""
        chain_ok, bad_idx = self.verify_chain()
        if not chain_ok:
            raise AuditTamperingError(f"Audit log tampered at line {bad_idx} (E70-19)", code="AUDIT_TAMPERING_DETECTED")

        if not head_path.is_file():
            raise AuditTamperingError("Anchor head file not found", code="ANCHOR_FILE_NOT_FOUND")

        try:
            anchor_data = json.loads(head_path.read_text(encoding="utf-8"))
        except Exception as e:
            raise AuditTamperingError(f"Malformed anchor file: {e}", code="MALFORMED_ANCHOR")

        expected_head = anchor_data.get("head_hash")
        expected_count = anchor_data.get("event_count", 0)
        actual_count = self.get_event_count()

        if actual_count < expected_count:
            raise AuditTamperingError(
                f"Audit log truncated: current {actual_count} < expected {expected_count} (E70-20)",
                code="AUDIT_TRUNCATION_DETECTED",
            )

        if self._current_hash != expected_head:
            code = "AUDIT_ROLLBACK_DETECTED" if actual_count >= expected_count else "AUDIT_TRUNCATION_DETECTED"
            raise AuditTamperingError(
                f"Audit head hash mismatch: current '{self._current_hash}' != anchor '{expected_head}' (E70-20 / E70-21)",
                code=code,
            )

        return True, None

    def verify_chain(self) -> Tuple[bool, Optional[int]]:
        """Verify unbroken cryptographic integrity of the audit log."""
        if not self.log_path.is_file():
            return True, None

        lines = [l.strip() for l in self.log_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        expected_prev = "0" * 64

        for idx, line in enumerate(lines):
            try:
                record = json.loads(line)
            except Exception:
                return False, idx

            prev_hash = record.get("prev_hash")
            event_hash = record.get("event_hash")

            if prev_hash != expected_prev:
                return False, idx

            # Reconstruct canonical message
            clean_rec = {k: v for k, v in record.items() if k not in ("prev_hash", "event_hash")}
            canonical_msg = f"{prev_hash}|{json.dumps(clean_rec, sort_keys=True, ensure_ascii=False)}"
            computed_hash = hmac.new(self.signing_key, canonical_msg.encode("utf-8"), hashlib.sha256).hexdigest()

            if not hmac.compare_digest(event_hash, computed_hash):
                return False, idx

            expected_prev = event_hash

        return True, None

    def is_live_custody_verified(self) -> bool:
        """Report whether audit signing key possesses verified OS DPAPI custody."""
        return self.is_live_key_custody


# ---------------------------------------------------------------------------
# 8. Secure Human Review Workbench Adapter
# ---------------------------------------------------------------------------

class SecureWorkbenchAdapter:
    """Security guard and adapter integrating SyntheticHumanReviewWorkbench with identity, MFA, and ABAC."""

    def __init__(
        self,
        workbench: Any,
        session_manager: ReviewSessionManager,
        abac_engine: ABACPolicyEngine,
        audit_logger: SecurityAuditLogger,
        decision_provenance: DecisionProvenanceEngine,
        identity_backend: Optional[Any] = None,
    ):
        self.workbench = workbench
        self.session_manager = session_manager
        self.abac = abac_engine
        self.audit = audit_logger
        self.provenance = decision_provenance
        self.identity_backend = identity_backend

    def _authorize(
        self,
        session_token: str,
        action: str,
        resource_id: str,
        resource_type: str = "REVIEW_PACKET",
    ) -> ReviewSession:
        """Validate session and evaluate ABAC policy before executing privileged operations."""
        if not session_token:
            self.audit.log_event(
                action=action,
                principal_id="ANONYMOUS",
                scope="UNKNOWN",
                result="DENIED",
                error_code="DENIED_SECURITY_SESSION_REQUIRED",
            )
            raise ABACDeniedError("Security session token is required", code="DENIED_SECURITY_SESSION_REQUIRED")

        expected_pid = None
        if self.identity_backend:
            try:
                curr_principal = self.identity_backend.get_current_principal()
                expected_pid = curr_principal.principal_id
            except Exception as e:
                self.audit.log_event(
                    action=action,
                    principal_id="UNKNOWN",
                    scope="UNKNOWN",
                    result="DENIED",
                    error_code="DENIED_IDENTITY_LOOKUP_FAILED",
                )
                raise AuthenticationError(f"Current OS identity lookup failed: {e}", code="DENIED_IDENTITY_LOOKUP_FAILED")

        try:
            session = self.session_manager.validate_session(session_token, expected_principal_id=expected_pid)
        except SessionError as se:
            self.audit.log_event(
                action=action,
                principal_id="UNKNOWN",
                scope="UNKNOWN",
                result="DENIED",
                error_code=se.code,
            )
            raise

        req = ABACRequest(
            principal_id=session.principal_id,
            role=session.role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            processing_mode=session.processing_mode,
            authorization_scope=session.scope,
            purpose="OFFLINE_RESEARCH_REVIEW",
            session_status="ACTIVE",
            expiry_status="VALID",
        )

        try:
            self.abac.evaluate(req)
        except ABACDeniedError as ae:
            self.audit.log_event(
                action=action,
                principal_id=session.principal_id,
                scope=session.scope,
                result="DENIED",
                error_code=ae.code,
            )
            raise

        return session

    def prepare_review_packet(
        self,
        session_token: str,
        report_path: pathlib.Path | str,
        output_dir: pathlib.Path | str,
        manifest_path: Optional[pathlib.Path | str] = None,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute review.prepare under verified session and ABAC authorization."""
        res_id = str(report_path)
        session = self._authorize(session_token, action="review.prepare", resource_id=res_id)

        try:
            res = self.workbench.prepare_review_packet(
                report_path=report_path,
                output_dir=output_dir,
                manifest_path=manifest_path,
                session_id=session_id or session.session_id,
                _internal_authorized=True,
            )
            self.audit.log_event(
                action="review.prepare",
                principal_id=session.principal_id,
                scope=session.scope,
                result="SUCCESS",
                metadata={"report_path": str(report_path)},
            )
            return res
        except Exception as e:
            self.audit.log_event(
                action="review.prepare",
                principal_id=session.principal_id,
                scope=session.scope,
                result="ERROR",
                error_code=getattr(e, "code", "PREPARE_ERROR"),
            )
            raise

    def validate_packet(
        self,
        session_token: str,
        packet_path: pathlib.Path | str,
        expected_run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute review.validate under verified session and ABAC authorization."""
        res_id = str(packet_path)
        session = self._authorize(session_token, action="review.validate", resource_id=res_id)

        try:
            res = self.workbench.validate_packet(
                packet_path=packet_path,
                expected_run_id=expected_run_id,
            )
            self.audit.log_event(
                action="review.validate",
                principal_id=session.principal_id,
                scope=session.scope,
                result="SUCCESS",
                metadata={"packet_path": str(packet_path)},
            )
            return res
        except Exception as e:
            self.audit.log_event(
                action="review.validate",
                principal_id=session.principal_id,
                scope=session.scope,
                result="ERROR",
                error_code=getattr(e, "code", "VALIDATE_ERROR"),
            )
            raise

    def read_packet(
        self,
        session_token: str,
        packet_path: pathlib.Path | str,
    ) -> Dict[str, Any]:
        """Execute review.read under verified session and ABAC authorization."""
        res_id = str(packet_path)
        session = self._authorize(session_token, action="review.read", resource_id=res_id)

        try:
            valid_path = self.workbench.verify_path(packet_path)
            data = json.loads(valid_path.read_text(encoding="utf-8"))
            self.audit.log_event(
                action="review.read",
                principal_id=session.principal_id,
                scope=session.scope,
                result="SUCCESS",
                metadata={"packet_path": str(packet_path)},
            )
            return data
        except Exception as e:
            self.audit.log_event(
                action="review.read",
                principal_id=session.principal_id,
                scope=session.scope,
                result="ERROR",
                error_code=getattr(e, "code", "READ_ERROR"),
            )
            raise

    def record_decisions(
        self,
        session_token: str,
        packet_path: pathlib.Path | str,
        decisions_path: pathlib.Path | str,
        output_path: pathlib.Path | str,
    ) -> Dict[str, Any]:
        """Execute review.record under verified session, ABAC authorization, and provenance checks."""
        res_id = str(decisions_path)
        session = self._authorize(session_token, action="review.record", resource_id=res_id, resource_type="REVIEW_DECISION")

        # Load packet & decisions for provenance validation
        valid_packet_path = self.workbench.verify_path(packet_path)
        valid_decisions_path = self.workbench.verify_path(decisions_path)

        packet_data = json.loads(valid_packet_path.read_text(encoding="utf-8"))
        dec_data = json.loads(valid_decisions_path.read_text(encoding="utf-8"))

        # Pre-validate provenance & evidence anchors
        try:
            self.provenance.validate_decision_submission(
                session=session,
                packet_data=packet_data,
                decision_request=dec_data,
            )
        except DecisionProvenanceError as dpe:
            self.audit.log_event(
                action="review.record",
                principal_id=session.principal_id,
                scope=session.scope,
                result="REJECTED",
                error_code=dpe.code,
            )
            raise

        try:
            res = self.workbench.record_decisions(
                packet_path=packet_path,
                decisions_path=decisions_path,
                output_path=output_path,
                _internal_authorized=True,
            )
            self.audit.log_event(
                action="review.record",
                principal_id=session.principal_id,
                scope=session.scope,
                result="SUCCESS",
                metadata={"output_path": str(output_path)},
            )
            return res
        except Exception as e:
            self.audit.log_event(
                action="review.record",
                principal_id=session.principal_id,
                scope=session.scope,
                result="ERROR",
                error_code=getattr(e, "code", "RECORD_ERROR"),
            )
            raise

    def get_status(
        self,
        session_token: str,
        packet_path: pathlib.Path | str,
    ) -> Dict[str, Any]:
        """Execute review.status under verified session and ABAC authorization."""
        res_id = str(packet_path)
        session = self._authorize(session_token, action="review.status", resource_id=res_id)

        try:
            res = self.workbench.get_status(packet_path=packet_path)
            self.audit.log_event(
                action="review.status",
                principal_id=session.principal_id,
                scope=session.scope,
                result="SUCCESS",
                metadata={"packet_path": str(packet_path)},
            )
            return res
        except Exception as e:
            self.audit.log_event(
                action="review.status",
                principal_id=session.principal_id,
                scope=session.scope,
                result="ERROR",
                error_code=getattr(e, "code", "STATUS_ERROR"),
            )
            raise

    def revoke_session(self, session_token: str, target_session_id: str) -> None:
        """Execute review.revoke under verified session and ABAC authorization."""
        session = self._authorize(session_token, action="review.revoke", resource_id=target_session_id, resource_type="SESSION")
        self.session_manager.revoke_session(target_session_id)
        self.audit.log_event(
            action="review.revoke",
            principal_id=session.principal_id,
            scope=session.scope,
            result="SUCCESS",
            metadata={"revoked_session_id": target_session_id},
        )
