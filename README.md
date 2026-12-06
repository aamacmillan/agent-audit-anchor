# agent-audit-anchor

`agent-audit-anchor` keeps an AI agent audit log tamper-evident and lets a third party check, without trusting the operator, that a batch of log records existed no later than a Bitcoin block time. Records are hash-chained on the machine that writes them. Each batch has a Merkle root. That root is timestamped with public OpenTimestamps calendar servers. A completed attestation names a Bitcoin block. Only 32-byte digests are sent to the calendars.

## Quickstart

Python 3.10 to 3.13. Install from a checkout:

```bash
pip install -e .
```

```python
from agent_audit_anchor import AuditLog

log = AuditLog("audit.jsonl")
log.append(actor="agent-1", action="search", input="synthetic query", output="synthetic result")
batch = log.seal_batch()
print(batch.root)
```

The same steps on the command line:

```bash
audit-anchor append --log audit.jsonl --actor agent-1 --action search \
  --input "synthetic query" --output "synthetic result"
audit-anchor seal --log audit.jsonl
audit-anchor verify --log audit.jsonl
```

`audit-anchor stamp --log audit.jsonl` submits the latest batch root to the default calendars. `audit-anchor stamp --log audit.jsonl --offline` records the batch and does not open a network connection. `examples/basic.py --offline` logs three actions, seals a batch, and checks the chain and an inclusion proof.

## How it works

Each record stores `seq`, `ts` (UTC, `YYYY-MM-DDTHH:MM:SS.ffffffZ`), `actor`, `action`, `input_digest`, `output_digest`, `metadata`, `prev_hash`, and `hash`. `hash` is SHA-256 over the UTF-8 bytes of a canonical JSON encoding of the record with `hash` removed.

Canonical JSON is `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`. Object keys are sorted at every level. There is no whitespace between tokens. Strings use ordinary JSON escaping. Characters outside the control range are written as UTF-8. The first record sets `prev_hash` to 64 zero characters. Each later record sets `prev_hash` to the previous `hash`. `verify_chain` checks types, sequence numbers, links, and hashes, and stops at the first record that fails. `input` and `output` passed to `append` are digested and discarded. The log stores the digests.

`seal_batch` takes every record since the previous seal. The leaves are the 32-byte record hashes, in `seq` order. Each leaf is hashed as SHA-256(0x00 followed by the record hash) and each parent as SHA-256(0x01 followed by the left child and the right child). The prefixes separate a leaf from an internal node. A level with one node is the root, so a one-record batch's root is that leaf hash, not the raw record hash. A level with an odd count greater than one promotes the last node to the next level unchanged, so the root of three leaves is not the root of those three leaves with the last one repeated. The manifest is appended to `<log>.batches.jsonl` and stores `batch_id`, `first_seq`, `last_seq`, `root`, and `leaf_count`.

`prove` returns the sibling hashes from a record to its batch root, plus `leaf_index` and `leaf_count`. A promoted node has no sibling at that level. `verify_inclusion` recomputes the root from the record hash and the path. `InclusionProof.verify` also checks that `leaf_index` and `leaf_count` describe the same path shape, so a path built for a different leaf is rejected.

`stamp` submits the 32-byte batch root to each configured calendar with `POST /digest`. The default calendars are `https://a.pool.opentimestamps.org`, `https://b.pool.opentimestamps.org`, and `https://a.pool.eternitywall.com`. The list is an argument on `AuditLog.stamp` and a repeated `--calendar` on the command. Responses are merged into one detached `.ots` proof under `<log>.proofs/`. The file has the OpenTimestamps header magic, major version 1, the SHA-256 file-hash tag, the digest, and a timestamp tree. Branches for the separate calendars are forks in that tree. `upgrade` calls `GET /timestamp/<hex>` only for pending `https` URIs on the calendar allowlist. The allowlist is the configured calendar hosts plus hosts ending in `.calendar.opentimestamps.org` or `.calendar.eternitywall.com`. `inspect` reports each calendar as pending, or reports a Bitcoin attestation and its block height. `verify_chain` also requires each line to be byte-identical to its canonical JSON, so a duplicate key is rejected.

```
  record 1          record 2          record 3
  hash H1 --------> hash H2 --------> hash H3     hash chain
     \                  |                 /
      +-----------------+----------------+
                        |
                  Merkle root R
                        |
         +--------------+--------------+
         |                             |
   calendar A                    calendar B
         \                             /
          +-------------+--------------+
                        |
               Bitcoin block header
```

## What a proof shows and what it does not

A completed Bitcoin attestation shows that the batch root existed by the time of the named block, once that attestation has been checked against the block header. A pending calendar entry is a promise that the calendar stored the commitment. It is not yet a Bitcoin time.

The proof does not prevent deletion of the local log. The chain detects an edit, a gap, a reorder, or an insert that breaks a link, and a sealed batch detects a missing sealed record, but an operator who deletes the log and the proof removes the local evidence. The proof does not show that the logged action happened, or that the content behind a digest was true. It shows that a particular 32-byte root was committed.

Verification of a Bitcoin attestation against a block header is not implemented in v0.1. `check_bitcoin_attestations(proof, header_source)` is the extension point. A header source returns the 32-byte merkle root of a block, in internal byte order, or nothing if the header is unavailable. The function compares that root to the committed digest and does not contact the network.

To check an attestation today, use the reference `ots` client. `ots info proof.ots` prints the pending calendars and any Bitcoin height. `ots verify -d <hex-root> proof.ots` checks the proof for that batch root. The verify command needs access to a Bitcoin node.

## Privacy

Calendar submission sends the 32-byte batch root and nothing else. Upgrade requests send the hex of a commitment that is already inside the proof. Prompts, documents, and other sensitive inputs should be passed as `input` or `output`, or pre-hashed with `digest_bytes`, `digest_text`, or `digest_file`. The log then stores only the digest. `actor`, `action`, `metadata`, and timestamps are stored in full, so those fields should not contain secrets.

## Limitations and roadmap

v0.1 does not download Bitcoin block headers and does not read a block time. A single writer is assumed. Writers share a file lock that uses `fcntl`, so the package is POSIX-only. Truncation of a suffix that was never sealed is not visible to the hash chain, because the remaining prefix is still valid. Deleting the log defeats a local check. Calendar operators see the batch root and the time of the request. They do not see the records. `upgrade` does not follow a pending URI whose host is outside the calendar allowlist.

Later work: verify Bitcoin attestations against block headers, a TypeScript port, and a decision-record schema for the `metadata` object.

## Related

- [bitcoin-psbt-mcp](https://github.com/aamacmillan/bitcoin-psbt-mcp) (planned)
- [ai-decision-record](https://github.com/aamacmillan/ai-decision-record) (planned)

## Licence

Apache-2.0. Copyright 2026 Anna A. MacMillan. See `LICENSE` and `NOTICE`.
