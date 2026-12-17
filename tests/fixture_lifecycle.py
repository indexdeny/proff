# -*- coding: utf-8 -*-
"""Fixture Lifecycle Management & Error Accounting Engine (TZ-0030).

Project: PsychoPassport Engine (proff)
Standard: PGSM v1.0.0
Canonical Path: tests/fixture_lifecycle.py
Target Task: TZ-0030-fixture-teardown-lifecycle-error-accounting

Enforces:
- Strict spatial ownership separating shared staging parents from exclusive fixture instances.
- Rejection of shared staging base deletion (F30-01).
- Non-suppression of primary cleanup exceptions (F30-02).
- Finite-state lifecycle accounting: CREATED -> REGISTERED -> ACTIVE -> CLEANUP_ATTEMPTED -> CLEANED / CLEANUP_FAILED.
- Anti-traversal, project boundary confinement, and reparse-point defense.
- Safe idempotency and partial-initialization resource tracking.
"""

from __future__ import annotations

import enum
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


class LifecycleState(str, enum.Enum):
    CREATED = "CREATED"
    REGISTERED = "REGISTERED"
    ACTIVE = "ACTIVE"
    CLEANUP_ATTEMPTED = "CLEANUP_ATTEMPTED"
    CLEANED = "CLEANED"
    CLEANUP_FAILED = "CLEANUP_FAILED"


class FixtureLifecycleError(Exception):
    """Base exception for fixture lifecycle errors."""
    pass


class FixtureOwnershipError(FixtureLifecycleError):
    """Raised when an operation targets an unowned or foreign resource."""
    pass


class FixtureBoundaryViolationError(FixtureLifecycleError):
    """Raised when a path targets a prohibited boundary (root, parent base, or external path)."""
    pass


class FixtureCleanupFailure(FixtureLifecycleError):
    """Raised when primary fixture cleanup fails, ensuring fail-closed reporting to unittest."""
    pass


@dataclass
class OwnedResource:
    """Explicit in-memory record of an owned test fixture resource."""
    path: Path
    canonical_path: Path
    approved_parent: Path
    exclusive_child: Path
    created_by_current_execution: bool
    state: LifecycleState
    cleanup_registered: bool = False
    cleanup_attempted: bool = False
    cleanup_succeeded: bool = False
    cleanup_error: Optional[Exception] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "path": str(self.path),
            "canonical_path": str(self.canonical_path),
            "approved_parent": str(self.approved_parent),
            "exclusive_child": str(self.exclusive_child),
            "created_by_current_execution": self.created_by_current_execution,
            "state": self.state.value,
            "cleanup_registered": self.cleanup_registered,
            "cleanup_attempted": self.cleanup_attempted,
            "cleanup_succeeded": self.cleanup_succeeded,
            "cleanup_error": repr(self.cleanup_error) if self.cleanup_error else None,
        }


class FixtureLifecycleManager:
    """Centralized lifecycle manager for test fixtures with strict ownership and error accounting."""

    def __init__(self, project_root: Optional[Path] = None) -> None:
        if project_root is None:
            self.project_root = Path(__file__).resolve().parent.parent
        else:
            self.project_root = Path(project_root).resolve()

        self.staging_root = (self.project_root / "outputs" / "staging").resolve()
        self._registry: Dict[str, OwnedResource] = {}

    @property
    def registry(self) -> Dict[str, OwnedResource]:
        return self._registry

    def verify_deletion_boundary(
        self,
        target_path: Path,
        approved_parent: Optional[Path] = None,
    ) -> Tuple[bool, str]:
        """Verify that target_path is safe for recursive deletion.
        
        Enforces:
        - Target is not Project Root.
        - Target is not Staging Root.
        - Target is not the shared allocation base (approved_parent).
        - Target is strictly inside staging_root.
        - Target does not escape via symbolic links or reparse points.
        """
        try:
            canonical_target = Path(target_path).resolve()
        except Exception as e:
            return False, f"Failed to resolve target canonical path: {e}"

        # 1. Project root guard
        if canonical_target == self.project_root:
            return False, "Target is the Project Root (prohibited)"

        if self.project_root in canonical_target.parents and canonical_target == self.project_root:
            return False, "Target matches Project Root"

        # 2. Staging root guard
        if canonical_target == self.staging_root:
            return False, "Target is the Staging Root (outputs/staging is a shared namespace)"

        # 3. Approved parent guard (shared staging base)
        if approved_parent is not None:
            try:
                canonical_parent = Path(approved_parent).resolve()
                if canonical_target == canonical_parent:
                    return False, "Target is the shared parent allocation base (F30-01 prohibited)"
            except Exception as e:
                return False, f"Failed to resolve approved_parent: {e}"

        # 4. Strict containment within staging_root
        try:
            canonical_target.relative_to(self.staging_root)
        except ValueError:
            return False, f"Target '{canonical_target}' is outside staging root '{self.staging_root}'"

        # 5. Must not be directly staging_root itself
        if canonical_target.parent == self.project_root and canonical_target.name == "outputs":
            return False, "Target is outputs root"

        # 6. Reparse-point / Junction / Symlink checks
        curr = target_path
        while curr != self.project_root and curr != curr.parent:
            if curr.is_symlink():
                # Check target
                try:
                    resolved_link = curr.resolve()
                    resolved_link.relative_to(self.staging_root)
                except (ValueError, RuntimeError):
                    return False, f"Symlink '{curr}' redirects outside approved staging"
            curr = curr.parent

        return True, "SAFE"

    def allocate_fixture_dir(
        self,
        approved_parent: Path,
        prefix: str = "tmp_fixture_",
    ) -> Path:
        """Allocate an exclusive child fixture directory under an approved parent base.
        
        Registers the resource in-memory with LifecycleState.CREATED.
        """
        staging_base = Path(approved_parent).resolve()
        # Verify parent base is within staging
        try:
            staging_base.relative_to(self.staging_root)
        except ValueError:
            raise FixtureBoundaryViolationError(
                f"Approved parent '{approved_parent}' must reside within '{self.staging_root}'"
            )

        staging_base.mkdir(parents=True, exist_ok=True)

        # Allocate exclusive instance directory using tempfile.mkdtemp
        raw_dir = tempfile.mkdtemp(prefix=prefix, dir=staging_base)
        child_path = Path(raw_dir)
        canonical_child = child_path.resolve()

        resource = OwnedResource(
            path=child_path,
            canonical_path=canonical_child,
            approved_parent=staging_base,
            exclusive_child=canonical_child,
            created_by_current_execution=True,
            state=LifecycleState.CREATED,
            cleanup_registered=False,
            cleanup_attempted=False,
            cleanup_succeeded=False,
            cleanup_error=None,
        )
        self._registry[str(canonical_child)] = resource
        return child_path

    def register_cleanup(
        self,
        test_case_or_cls: Any,
        target_path: Path,
    ) -> None:
        """Register deterministic cleanup with a unittest.TestCase instance or class."""
        canonical_target = Path(target_path).resolve()
        key = str(canonical_target)
        if key not in self._registry:
            raise FixtureOwnershipError(
                f"Cannot register cleanup for unowned resource: {target_path}"
            )

        res = self._registry[key]
        cleanup_callable = lambda: self.clean_resource(canonical_target, raise_on_error=True)

        if hasattr(test_case_or_cls, "addCleanup") and callable(getattr(test_case_or_cls, "addCleanup")):
            test_case_or_cls.addCleanup(cleanup_callable)
            res.cleanup_registered = True
            res.state = LifecycleState.REGISTERED
        elif hasattr(test_case_or_cls, "addClassCleanup") and callable(getattr(test_case_or_cls, "addClassCleanup")):
            test_case_or_cls.addClassCleanup(cleanup_callable)
            res.cleanup_registered = True
            res.state = LifecycleState.REGISTERED
        else:
            # Fallback for manual or non-unittest contexts
            res.cleanup_registered = True
            res.state = LifecycleState.REGISTERED

    def clean_resource(
        self,
        target_path: Path,
        raise_on_error: bool = True,
    ) -> bool:
        """Execute fail-closed, idempotent cleanup of an owned fixture directory.
        
        - Refuses deletion if target is not owned by current execution.
        - Refuses deletion of project root, staging root, or shared parent bases.
        - Propagates any cleanup exception if raise_on_error=True.
        - Transitions state: CLEANUP_ATTEMPTED -> CLEANED or CLEANUP_FAILED.
        """
        canonical_target = Path(target_path).resolve()
        key = str(canonical_target)

        # 1. Ownership check
        if key not in self._registry:
            # Unowned resource
            raise FixtureOwnershipError(
                f"UNOWNED_RESOURCE_DELETION_REJECTED: Target '{target_path}' was not allocated by this manager."
            )

        res = self._registry[key]
        if not res.created_by_current_execution:
            raise FixtureOwnershipError(
                f"UNOWNED_RESOURCE_DELETION_REJECTED: Resource '{target_path}' was not created by current execution."
            )

        # 2. Idempotency check: if already cleaned and path does not exist on disk
        if res.state == LifecycleState.CLEANED and not canonical_target.exists():
            return True

        # 3. Boundary verification
        is_safe, reason = self.verify_deletion_boundary(canonical_target, approved_parent=res.approved_parent)
        if not is_safe:
            res.state = LifecycleState.CLEANUP_FAILED
            res.cleanup_error = FixtureBoundaryViolationError(reason)
            if raise_on_error:
                raise FixtureBoundaryViolationError(f"BOUNDARY_VIOLATION: {reason}")
            return False

        # 4. Attempt deletion
        res.cleanup_attempted = True
        res.state = LifecycleState.CLEANUP_ATTEMPTED

        if not canonical_target.exists():
            # Already deleted or empty
            res.state = LifecycleState.CLEANED
            res.cleanup_succeeded = True
            return True

        try:
            if canonical_target.is_file() or canonical_target.is_symlink():
                canonical_target.unlink()
            else:
                # Primary cleanup: must NOT suppress errors!
                shutil.rmtree(canonical_target, ignore_errors=False)

            if canonical_target.exists():
                raise OSError(f"Resource '{canonical_target}' still exists after deletion attempt")

            res.state = LifecycleState.CLEANED
            res.cleanup_succeeded = True
            return True

        except Exception as exc:
            res.state = LifecycleState.CLEANUP_FAILED
            res.cleanup_error = exc
            res.cleanup_succeeded = False
            if raise_on_error:
                raise FixtureCleanupFailure(
                    f"CLEANUP_FAILED for owned fixture '{canonical_target}': {exc}"
                ) from exc
            return False

    def clean_all(self, raise_on_error: bool = True) -> List[Tuple[Path, bool, Optional[Exception]]]:
        """Attempt cleanup of all registered resources.
        
        Collects results across all resources. If raise_on_error is True and any cleanup
        failed, raises the first FixtureCleanupFailure.
        """
        results: List[Tuple[Path, bool, Optional[Exception]]] = []
        first_error: Optional[Exception] = None

        for key, res in list(self._registry.items()):
            try:
                success = self.clean_resource(res.canonical_path, raise_on_error=True)
                results.append((res.canonical_path, success, None))
            except Exception as exc:
                results.append((res.canonical_path, False, exc))
                if first_error is None:
                    first_error = exc

        if raise_on_error and first_error is not None:
            raise first_error

        return results


# Global singleton instance for convenient test integration
_default_manager: Optional[FixtureLifecycleManager] = None


def get_default_lifecycle_manager(project_root: Optional[Path] = None) -> FixtureLifecycleManager:
    global _default_manager
    if _default_manager is None or (project_root is not None and _default_manager.project_root != Path(project_root).resolve()):
        _default_manager = FixtureLifecycleManager(project_root=project_root)
    return _default_manager


def safe_clean_child_fixture(
    child_dir: Path,
    approved_parent: Path,
    project_root: Optional[Path] = None,
    raise_on_error: bool = True,
) -> bool:
    """Convenience helper to safely delete an exclusive child directory without deleting the parent.
    
    Verifies:
    1. child_dir != approved_parent.
    2. child_dir is inside approved_parent.
    3. approved_parent is inside staging.
    4. ignore_errors=False.
    """
    root = Path(project_root).resolve() if project_root else Path(__file__).resolve().parent.parent
    staging_root = (root / "outputs" / "staging").resolve()

    canonical_child = Path(child_dir).resolve()
    canonical_parent = Path(approved_parent).resolve()

    # Rejection of parent deletion (F30-01)
    if canonical_child == canonical_parent:
        msg = f"SHARED_PARENT_DELETION_REJECTED: Cannot delete shared parent base '{approved_parent}'"
        if raise_on_error:
            raise FixtureBoundaryViolationError(msg)
        return False

    # Containment check
    try:
        canonical_child.relative_to(canonical_parent)
    except ValueError:
        msg = f"CHILD_NOT_IN_PARENT: '{child_dir}' does not reside inside '{approved_parent}'"
        if raise_on_error:
            raise FixtureBoundaryViolationError(msg)
        return False

    # Parent within staging check
    try:
        canonical_parent.relative_to(staging_root)
    except ValueError:
        msg = f"PARENT_OUTSIDE_STAGING: '{approved_parent}' does not reside inside '{staging_root}'"
        if raise_on_error:
            raise FixtureBoundaryViolationError(msg)
        return False

    if not canonical_child.exists():
        return True

    try:
        if canonical_child.is_file() or canonical_child.is_symlink():
            canonical_child.unlink()
        else:
            shutil.rmtree(canonical_child, ignore_errors=False)
        return True
    except Exception as exc:
        if raise_on_error:
            raise FixtureCleanupFailure(
                f"CLEANUP_FAILED: Failed to remove fixture child '{child_dir}': {exc}"
            ) from exc
        return False
