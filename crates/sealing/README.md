# disk-archive-sealing

Opt-in recoverable sealing of flagged secret spans (issue 41). **Not used by the
archiver.** The default pipeline still redacts irreversibly. Read
[ADR 008](../../docs/adr/008-recoverable-span-sealing.md) for the threat model,
format and the owner decisions that must come before any integration.

- `Keyring::generate` / `rotate`: random 256-bit AES-256-GCM-SIV keys with public
  64-bit key ids. The last key seals; retired keys only open.
- `seal` / `open`: one marker
  `[ENCRYPTED-SECRET:v1:<label>:<kid>:<base64url(nonce‖ct‖tag)>]`, authenticated over
  the label, key id and a caller context such as the archive object key.
- `seal_spans` / `restore`: byte-exact replacement and inverse for sorted, disjoint
  spans. Input that already contains marker text is refused (`Ambiguous`). Any
  malformed, unknown-key or unauthenticated marker fails the entire restore.
- `load` / `write_new`: a no-follow, owner-only (no group/other bits) key file in an
  owner-only directory. `write_new` never overwrites. `ensure_outside_roots` rejects
  key paths inside archive roots or the work directory.

Errors are static categories. No secret-bearing type implements `Debug`, `Clone` or
serialization. Tests use synthetic values only.
