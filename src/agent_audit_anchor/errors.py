"""Errors raised by agent-audit-anchor."""

from __future__ import annotations


class AuditAnchorError(Exception):
    """Base class for errors raised by this package."""


class ChainIntegrityError(AuditAnchorError):
    """The hash chain or a sealed batch does not verify."""

    def __init__(
        self,
        seq: int | None,
        reason: str | None,
        detail: str | None = None,
    ) -> None:
        self.seq = seq
        self.reason = reason
        self.detail = detail
        message = f"chain failed at seq {seq}: {reason}"
        if detail:
            message = f"{message} ({detail})"
        super().__init__(message)


class SealError(AuditAnchorError):
    """A batch cannot be sealed, or a record is not in a sealed batch."""


class StampError(AuditAnchorError):
    """A calendar submission or proof upgrade failed."""


class ProofError(AuditAnchorError):
    """A proof, timestamp, or batch manifest is malformed."""
