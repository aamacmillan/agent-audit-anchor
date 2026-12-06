"""Tamper-evident AI agent audit logs, anchored to Bitcoin with OpenTimestamps."""

from agent_audit_anchor.canonical import digest_bytes, digest_file, digest_text
from agent_audit_anchor.decorator import audited
from agent_audit_anchor.log import (
    AuditLog,
    BatchManifest,
    ChainReport,
    InclusionProof,
    Record,
    VerifyReport,
    verify_chain,
    verify_log,
)
from agent_audit_anchor.merkle import merkle_root, verify_inclusion
from agent_audit_anchor.ots import (
    DEFAULT_CALENDARS,
    BitcoinAttestation,
    BlockHeaderSource,
    DetachedProof,
    PendingAttestation,
    check_bitcoin_attestations,
    inspect_proof,
    upgrade_proof,
)

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_CALENDARS",
    "AuditLog",
    "BatchManifest",
    "BitcoinAttestation",
    "BlockHeaderSource",
    "ChainReport",
    "DetachedProof",
    "InclusionProof",
    "PendingAttestation",
    "Record",
    "VerifyReport",
    "audited",
    "check_bitcoin_attestations",
    "digest_bytes",
    "digest_file",
    "digest_text",
    "inspect_proof",
    "merkle_root",
    "upgrade_proof",
    "verify_chain",
    "verify_inclusion",
    "verify_log",
]
