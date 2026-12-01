# 008 — Recoverable sealing of flagged secret spans

**Status:** Proposed. The primitive is implemented; pipeline use awaits the owner decisions below.
**Owners:** Maintainers · **Last updated:** 2026-11-30
**Links:** [issue 41](https://github.com/nigel-upstart/disk-archive/issues/41),
[PEM boundaries 38](https://github.com/nigel-upstart/disk-archive/issues/38),
[encoded secrets 18](https://github.com/nigel-upstart/disk-archive/issues/18),
[crypto provider ADR 006](006-crypto-provider.md), [design](../design.md)

## Context & Problem Statement

Redaction is irreversible. When a detector over-matches, the legitimate content is lost
(#38 is a real example). Issue 41 asks for flagged spans to be encrypted instead, with
local key material that is never uploaded. That way the redactor can be conservative
without permanently losing data.

Encryption changes what an archive discloses. Today an S3 object contains no flagged
secret in any form. With sealing, every object contains every flagged secret, and
anyone holding the key plus read access to the bucket can recover them. Sealing is
therefore an owner decision, not a default. Until it is approved, the pipeline keeps
redacting.

## Threat model

| Actor / event | Redaction today | With sealing |
| --- | --- | --- |
| Bucket reader without the key | Learns nothing about flagged values | Learns span count, approximate lengths, labels and key ids |
| Bucket reader who obtains the key | Learns nothing | Recovers **every** sealed secret in every object sealed under that key |
| Attacker who modifies a marker or moves it to another context | Not applicable | Recovery fails (authenticated). Reordering or duplicating valid markers **within the same context** is not detected, because markers are not bound to position. Deleting a whole marker, or corrupting its prefix so it is no longer recognized, is also not detected; recovery then keeps those bytes as ordinary text. |
| Operator loses the key without a backup | Not applicable | Equivalent to redaction: the spans are unrecoverable |
| Key file is discovered by the archiver itself | Not applicable | Prevented only if the integration calls `ensure_outside_roots` (requirement 7 below); `load` and `write_new` do not know the roots |
| Undetected secret (scanner miss) | Uploaded | Uploaded. Sealing does not improve detection. |

Sealing protects availability of over-redacted content. It does **not** reduce exposure
compared with redaction. It only moves the trust boundary from "nothing recoverable" to
"key custody". Local logs, plaintext sources and the scanner's coverage are unchanged.

## Decision (primitive)

`crates/sealing` (`disk-archive-sealing`) implements the primitive only:

- **AEAD:** AES-256-GCM-SIV from `aws-lc-rs`, which is already resolved through rustls
  and the Kingfisher catalog (ADR 006). No second crypto implementation and no new
  crate in `Cargo.lock`. GCM-SIV keeps confidentiality if a random nonce ever
  repeats, apart from revealing equality of identical inputs. With plain GCM, a
  repeated nonce leaks the authentication key.
- **Key:** 256 bits from the operating system generator via `aws_lc_rs::rand`. It is
  never derived from a password, salt or path.
- **Nonce:** 96 bits, freshly random per span, stored in the marker. Sealing the same
  value twice yields different markers.
- **Salts are not keys.** The issue's "salt+key (+IV)" framing needs one correction.
  Salts, IVs and nonces are public by design and stored next to the ciphertext. Only
  the key must stay secret. A per-file HKDF salt was considered for deriving subkeys,
  but GCM-SIV with random nonces does not need it, and per-span salt bytes would
  enlarge every marker.
- **Marker:** `[ENCRYPTED-SECRET:v1:<label>:<kid>:<base64url-nopad(nonce‖ct‖tag)>]`. It is
  printable ASCII with no quotes, backslashes or whitespace, so it is safe inside JSON
  strings and JSONL records stay valid. The overhead is 28 bytes plus base64 expansion
  and about 45 bytes of framing. Spans are capped at 64 KiB.
- **Associated data:** a domain string, the key id, the detector label and a
  caller-supplied context, all length-prefixed. Relabelling, key-id substitution or
  moving a marker into another context fails authentication.
- **Key ids** are 64 random bits, public and non-secret. Recovery uses them to choose
  a key, which supports rotation.
- **Keyring file:** versioned text; `retired` entries open only, and exactly one
  trailing `active` entry seals. Loading validates the parent directory descriptor, then opens
  the file relative to it (`openat`, no symlink follow, non-blocking) and checks the opened
  descriptor. The file must be regular, owned by the effective
  user and grant no group or other permission bits (for example 0600 or 0400). Its parent directory must be owned by
  that user and grant no group/other access. Writing never overwrites an existing
  file. `ensure_outside_roots` rejects key paths that resolve inside a configured
  root or the work directory.
- **Recovery is fail-closed for recognized markers:** a malformed marker, unknown key id, wrong key, wrong
  context or tampered byte fails the entire `restore` call and returns no partial
  output. Every `[ENCRYPTED-SECRET:` occurrence is reserved, so an unsupported version
  fails instead of passing through. Bytes that no longer start with the family prefix
  are not markers and are not authenticated, so recovery does not detect a removed
  or prefix-corrupted marker. `seal_spans` refuses input that already contains that prefix outside
  the sealed spans, so `restore` is an exact byte-for-byte inverse. It never guesses.

The default archive path, frozen goldens and verified kernels are unchanged by this
ADR. A gitignored folder in the repository is **not** an acceptable key location:
gitignore protects nothing from other local users, backups or `git add -f`, and a
key in the repository's tree may sit inside an archived root.

## Required behavior if pipeline use is approved

These are constraints on the follow-up integration. This ADR does not implement them.

1. **Missing, unreadable, corrupt or over-permissive key → block the file.** Never fall
   back to plaintext. Whether to fall back to irreversible redaction is decision D4.
2. Seal only what redaction would otherwise remove: literal needles and inline PEM.
   Multiline PEM (#38/#42) and decoded-carrier findings (#18) stay redact-or-block
   until offset-aware span mapping exists. Literal presence elsewhere is not an
   exemption.
3. Later stages must not re-process markers. The legacy environment-assignment regex
   (`…TOKEN=` followed by `[^\s"']+`) would irreversibly replace a sealed marker. The
   needle guard and whole-output rescan still run on the sealed output. A remaining
   finding drops or blocks exactly as today.
4. Marker growth counts against `max_output_line_bytes` and the literal copy budget.
   Overflow blocks; it never truncates.
5. The context should be the archive object key, so a marker cannot be replayed into
   another object (decision D5).
6. Never log plaintext, markers, key bytes or key paths. SQLite stores only counts and
   key ids.
7. Call `ensure_outside_roots` with every configured root and the work directory
   before `write_new` and at every startup before `load`. Treat `KeyInsideRoot` or
   `KeyFile` as a configuration error and block, so discovery can never archive or
   delete the key.

Evidence gathered now: `crates/sealing/tests/scanner.rs` runs the production built-in
catalog over 576 synthetic markers, including markers directly after `password=`,
`api_key`, `token` and bearer keywords, with zero findings. This is a regression
control, not a guarantee about future catalog versions. A future generic rule could
flag markers, and that must surface as a failing test, not be suppressed.

## Owner decisions required before enabling

| ID | Decision | Recommendation |
| --- | --- | --- |
| D1 | Accept that S3 objects contain recoverable secrets, so key compromise exposes every object sealed under that key | Opt-in per deployment only; keep redaction as the default |
| D2 | Key custody and backup: where the only copy lives, who holds an offline backup, and how a backup is restored | XDG data dir (`$XDG_DATA_HOME/disk-archive/keys`, mode 0700) plus an offline backup outside the archived host and bucket; never S3, never the repository |
| D3 | Rotation cadence and retirement | Rotate at least yearly and on any suspected exposure. Keep retired keys while their archives are retained. Deleting a retired key is deliberate crypto-shredding. |
| D4 | Seal failure (key unavailable or invalid): block, or fall back to irreversible redaction | Block, consistent with the existing fail-closed posture |
| D5 | Bind the associated-data context to the archive object key | Bind it. Renaming or copying an object then requires the original key string to recover. |
| D6 | Whether a recovery tool may write plaintext to disk, and where | Write only to an operator-chosen path outside every root, and never upload it |

## Consequences

The primitive adds no crate to the resolved graph, only direct edges to already-locked
`aws-lc-rs`, `base64` 0.23, `rustix` and `zeroize`. The resolved `aws-lc-rs` feature
set is unchanged. AES-GCM-SIV security rests on AWS-LC, not on proofs in this
repository, and `crates/verified` gains nothing. Zeroization is best-effort, the same
as the redactor's buffers. Ciphertext reveals span length; padding was rejected
because it costs size and lengths are already approximate under base64.
Follow-up work (pipeline wiring, a recovery command, rotation tooling with atomic
replacement, and multiline PEM sealing after #42) is tracked separately from this
ADR.
