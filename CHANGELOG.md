# Changelog

## 0.1.0 - unreleased

- Append-only hash-chained JSONL audit log. Record hashes use canonical JSON. Each stored line must be byte-identical to that canonical form, so a duplicate key is rejected.
- Merkle batch seals and inclusion proofs. A leaf is SHA-256(0x00 || record hash) and a parent is SHA-256(0x01 || left || right). A lone odd node is promoted unchanged, so three leaves do not share a root with those leaves plus a repeated last leaf. An inclusion proof checks `leaf_index` and `leaf_count` against the path.
- Native OpenTimestamps detached proofs: calendar submission, upgrade, and inspect. Upgrade follows https hosts from the configured calendars and hosts ending in `.calendar.opentimestamps.org` or `.calendar.eternitywall.com`.
- `audit-anchor` command and an `@audited` wrapper for plain and async Python functions.
- POSIX only. The writer lock uses `fcntl`.
