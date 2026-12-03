# Remaining implementation work (temporary)

**Owner:** Maintainers · **Status:** Restart aid, not completion evidence
**Last updated:** 2026-11-30 · **Links:** [lifecycle](README.md), [authoritative issues](https://github.com/nigel-upstart/disk-archive/issues), [durable design](../docs/design.md)

Only unfinished work belongs here. Configuration/redaction, native scanning, storage,
metrics, synchronous production-source proofs, the async pipeline, performance collectors and
optional profiling are merged. Implementation does not close dependent acceptance.

## Remaining blockers

| Work | Remaining acceptance | Authoritative issue |
| --- | --- | --- |
| Performance | [First baseline review](../docs/perf-baseline-review.md) found unchanged-source false failures. #52 made scanner cache counters advisory and added an interim temp-byte headroom; the unchanged-source replay passes. Resolve scanner kernel determinism and the reviewed temp-byte envelope, add the reviewed activation path, then run the regression self-test. | [7](https://github.com/nigel-upstart/disk-archive/issues/7), [46](https://github.com/nigel-upstart/disk-archive/issues/46), [47](https://github.com/nigel-upstart/disk-archive/issues/47), [48](https://github.com/nigel-upstart/disk-archive/issues/48), [49](https://github.com/nigel-upstart/disk-archive/issues/49), [52](https://github.com/nigel-upstart/disk-archive/issues/52) |
| Operator docs / reference retirement | Validate draft commands against the integrated CLI using synthetic inputs. Preserve all 16 frozen goldens and provenance; freshly pass the real Rust comparison before deleting the sanitized reference. | [epic](https://github.com/nigel-upstart/disk-archive/issues/1) |
| Encoded redaction | Offset-aware decoded redaction remains follow-up work. Unsupported carriers retain sources and can accumulate a session-JSON backlog; merged blocking controls are not universal scanner completeness. | [18](https://github.com/nigel-upstart/disk-archive/issues/18) |
| Recoverable sealing | Owner decisions D1–D6 in ADR 008, then pipeline wiring, recovery command and rotation tooling. The primitive exists only as an unused library crate. | [41](https://github.com/nigel-upstart/disk-archive/issues/41) |
| Independent safety review | Final integrated cross-vendor review remains open. Genuine earlier Anthropic reviews do not supply final approval; later OpenAI-routed reviews must not be labeled Anthropic. | [epic](https://github.com/nigel-upstart/disk-archive/issues/1) |
| Storage external acceptance | Separately authorized synthetic real-S3 conditional-write/checksum/version/cancellation and corporate-proxy tests; no production roots. | [4](https://github.com/nigel-upstart/disk-archive/issues/4), [5](https://github.com/nigel-upstart/disk-archive/issues/5) |
| Supply chain | Final dependency graph, expiring exceptions, complete gates/SBOM/attestation and acceptance evidence. | [2](https://github.com/nigel-upstart/disk-archive/issues/2), [17](https://github.com/nigel-upstart/disk-archive/issues/17) |
| History/configuration audit | Record full-history, decoded-fixture and author audit receipts and confirm repository security settings. Public visibility and staged scanning are not audit evidence. | [epic](https://github.com/nigel-upstart/disk-archive/issues/1) |

[GitHub issues](https://github.com/nigel-upstart/disk-archive/issues) are authoritative.
Follow [AGENTS.md](../AGENTS.md) for verification, review and operational boundaries.

## Durable contracts

Use [design/proof scope](../docs/design.md), [ADRs](../docs/adr/001-rust-and-verus.md),
[application ownership/manifest protocol](../crates/archiver/README.md),
[storage](../docs/storage.md) and [dependency tracking](../docs/dependencies.md).
[Usage](../docs/usage.md) and [migration/recovery](../docs/migration-recovery.md) remain drafts.
Review permission is not permission for production operations, real-S3 acceptance or publication.
