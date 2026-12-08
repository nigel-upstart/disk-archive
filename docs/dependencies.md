# Dependency and toolchain policy

**Owner:** Maintainers · **Status:** Active · **Last updated:** 2026-11-30
**Links:** [crypto/native ADR](adr/006-crypto-provider.md), [scanner ADR](adr/005-scanner.md), [sealing ADR](adr/008-recoverable-span-sealing.md)

Prefer registry dependencies with a committed lockfile. Git dependencies require a full immutable
40-hex commit revision, never a tag or branch. Record repository, revision, purpose, feature set,
license/provenance and upgrade tracking here before adding one. Update cargo-deny allowlists and
resolved feature checks in the same production-dependency PR. An immutable revision is reproducible,
not automatically trustworthy: review upstream changes and advisories before upgrading.

## Git tracking

| Dependency | Upstream | Revision | Scope |
| --- | --- | --- | --- |
| AWS S3 transfer manager + synthetic mock | https://github.com/awslabs/aws-s3-transfer-manager-rs | `dc391970cd36e0d6d6ed044dcb3351b26131e9be` | Preview 0.3.1; Apache-2.0; manifest-only audited local patch |
| Kingfisher scanner/core/rules | https://github.com/mongodb/kingfisher | `98b67a0211b9818169cb0c3923619c00dd95c98b` | v2.20.0; scanner 4.1.0, core 2.1.0, rules 3.3.0; built-in detection only; #34 |
| OpenTelemetry Rust API, SDK, HTTP, OTLP and proto | https://github.com/open-telemetry/opentelemetry-rust | `372ebbc74d4dba71bb9820732f57f7316b4e7a1e` | 0.33.1 release (Apache-2.0), aggregate OTLP/HTTP protobuf for #61 |

The scanner uses source-built Vectorscan/sys 0.1.4. The workspace and fuzz graphs select no
Kingfisher scanner features and only `__scanner-internals` for rules. Catalog updates require
planted and benign corpus comparison. The transfer manager revision above is admitted only with the exact root path patches and
source-hash receipt in `vendor/transfer-manager/provenance.json`. Its original source, license and
notice are retained; no Rust source is modified. The workspace manifest removes omitted auxiliary
members and disables aws-config defaults while retaining HTTPS, Tokio and SSO. The resolved graph
still forbids credentials-process; this patch is not a general override escape.

Review the preview pin monthly: inspect upstream source changes and advisories, regenerate and
review the source receipt, recheck features/licenses/duplicate APIs, run HTTP/checksum/abort/TLS
regressions and full checks. Do not replace immutable revisions with moving main. A non-blocking
upstream compatibility workflow must remain separate from production admission; its output is
not permission to update the admitted source automatically.

The preview graph's `aws-smithy-dns 0.2.3` otherwise selects vulnerable Hickory 0.25.
The approved minimal registry-source patch upgrades to Hickory 0.26.3 (the patched 0.26 line,
including the approved 0.26.1 security fix) and adapts only runtime-provider, nameserver,
cache-size and fallible-builder APIs. No advisory is ignored. The published archive identity
is SHA-256 `3aec766384ece7e3e9ac462683a81a0c3803a1169900e071355d33c194d71fab`;
`vendor/aws-smithy-dns/provenance.json` records original and patched hashes, and
`compatibility.patch` records every change. Original manifests/source and Apache-2.0 license
are retained. Policy pins the receipt and exact path override; it rejects source, patch,
receipt, extra-file and symlink changes. Upgrade tracking belongs to issue 5: check monthly
for an upstream Smithy release supporting patched Hickory and remove this patch when available.
Exact duplicate-API and foldhash-Zlib allowances in deny.toml expire 2027-02-23.
The macOS-only core-foundation duplicate is required by Hickory's
system-configuration DNS integration versus rustls-native-certs' security-framework ABI.

## Optional OTLP run metrics (issue 61)

The [OpenTelemetry 0.33.1 release](https://github.com/open-telemetry/opentelemetry-rust/releases/tag/opentelemetry-0.33.1)
supplies the official metrics API, SDK and exporter. The application selects HTTP protobuf,
turns off upstream defaults, and installs a meter provider only during explicit CLI export.
The pinned upstream `http-proto` feature also compiles trace types. The feature gate permits
those types and rejects logs, internal SDK diagnostics, gRPC and upstream default HTTP clients.
The custom HTTP adapter reuses the already-locked Hyper, HTTP, async-trait and Rustls/AWS-LC
versions. Prost and the upstream message types decode the loopback payload in tests.
The adapter filters ambient headers and provides a bounded response body and request lifetime.
The upstream trace types require the SDK's rand 0.9 graph. Version-specific duplicate
entries for rand, rand_core, getrandom and the all-target UEFI bindings expire 2027-02-23.
Advisory, license and source gates apply to those versions.

Track security fixes and monthly exporter compatibility under #61. Review feature and crypto
resolution, then rerun the loopback wire/privacy, disabled, dry-run and stalled collector controls
as well as all supply-chain and SBOM gates before updating.

## Credential error classification (issue 36)

`disk-archive-storage` declares `aws-credential-types 1.3.1` (Apache-2.0, awslabs/aws-sdk-rust)
directly, with default features disabled. Its upstream defaults are empty. The crate and version
were already resolved through aws-config, so the lockfile only gains one dependency edge and
no package, source or feature changes. It is used only to downcast `CredentialsError`, which
aws-sdk-s3 and aws-config do not re-export. Track it with the aws-config upgrade cadence.

## Optional profiling admission (issue 8)

Registry pins checked with `cargo info` on 2026-10-21 (console-api rechecked 2026-10-24):
tracing 0.1.44 (MIT), tracing-subscriber
0.3.23 (MIT), tracing-chrome 0.7.2 (MIT, thoren-d/tracing-chrome), console-subscriber 0.5.0
and console-api 0.9.0 (MIT, tokio-rs/console), DHAT 0.3.3 (MIT OR Apache-2.0, nnethercote/dhat-rs).
The console owns its listener and uses two already-resolved crates directly: Tonic 0.14.6 (MIT,
hyperium/tonic) with the server and router features only, and tokio-stream 0.1.19 (MIT,
tokio-rs/tokio) with net support. They are optional, exact-pinned with locked transitive checksums; default normal application/helper trees must
exclude all exporters, subscribers and DHAT. The helper itself has zero default dependencies.
Console defaults/environment filtering and tracing-subscriber formatting/environment features
are disabled at direct declarations; no runtime environment filter is installed even if a
transitive crate unifies those capabilities. Console enables Tokio's tracing only in its opt-in
feature. Console's gRPC transport is plaintext loopback only; console-subscriber and console-api
disable direct defaults, and their normal dependency tree contains no TLS, AWS or credential
provider crate. The 2026-10-24 feature audit shows the complete AWS-LC/rustls/SDK feature sets are
identical to actual main 204034c3, including `aws-lc-sys/prebuilt-nasm` from the existing SDK
rustls and catalog graph, not optional profiling. Production crypto defaults are unchanged.
No optional library enters the dependency-free verified kernel.

Review these pins monthly for advisories and exporter behavior; rerun planted-input/thread-name
privacy controls, DHAT memory-export/command-line sanitization tests and default-tree checks.
The memory-export API is public but marked testing-only upstream; its finish-once behavior is
explicitly tested. A narrow miniz_oxide 0.8.9 duplicate allowance expires 2027-02-23: optional
DHAT/backtrace uses object decompression's 0.8 API while the current gzip compressor uses 0.9. This is not an
advisory waiver. Cargo-deny advisories/licenses/sources/bans passed on the initial optional graph.
The integrated graph additionally needs rustc-hash 1.1.0 for pinned DHAT versus native catalog
rustc-hash 2.1.3; that exact duplicate-API exception has the same owner/issue/expiry and is not an
advisory waiver. The separately tracked [RUSTSEC-2026-0542](https://rustsec.org/advisories/RUSTSEC-2026-0542)
maintenance exception expires 2027-02-23: `humantime` is present only through optional
`console-subscriber`, whose environment parsing we never call. There is no patched release;
recheck upstream under issue #8 and remove the exception when the dependency is removed.

Optional caller-side tools live only in `mise.profiling.toml`: samply 0.13.1 (mstange/samply),
flamegraph 0.6.14 (flamegraph-rs/flamegraph), tokio-console 0.1.14 (tokio-rs/console); all permissive
MIT/Apache-2.0 or MIT. Published package metadata and upstream release tags were checked before
pinning. They are never default application dependencies or default setup installs.

## Reviewed scanner exceptions (issue #17)

Owner is the repository maintainer. The supply-chain gate enforces the
**2027-02-23** expiry, exact package entries and attribution. Issue #17 tracks
removal. The Kingfisher upgrade drops the `term_size` and `unsafe-libyaml`
maintenance exceptions, the `colored` license exception and the duplicate skips
for packages absent from the upgraded graph. The duplicate policy keeps exact-version
entries for the reviewed incompatible APIs. New pairs include `faster-hex`, `lock_api`,
`parking_lot`, `parking_lot_core` and `redox_syscall`.
The SDK and scanner still require `untrusted` 0.9.0 and 0.7.1, respectively.
Both locks advance `rustix` to 1.1.6 and the workspace advances `url` to 2.5.9
to address [RUSTSEC-2026-0486](https://rustsec.org/advisories/RUSTSEC-2026-0486)
and [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592).

Two maintenance advisories have exact-ID exceptions. Mandatory Liquid still pulls
in unmaintained `anymap2` with scanner validator features disabled. `chrono` has
no patched release and is present through `s3s` in the synthetic S3 mock dev
graph. Retire the exceptions when the respective upstream dependencies migrate.

The exact-package license entries cover CC0-1.0 for `bip39`, `bitcoin_hashes` and
`hex-conservative`, Zlib for `foldhash` and `zlib-rs`, BSL-1.0 for `xxhash-rust`,
and NCSA for the isolated `libfuzzer-sys` dev tool. `kingfisher-rules` 3.3.0
declares Apache-2.0 AND MIT AND CC-BY-SA-4.0, with share-alike applying to the
bundled wordfreq data, Copyright 2022 Robyn Speer. The application source is MIT.
Release archives include the application license, Kingfisher license and notices,
catalog attribution and the bundled data's separate license and attribution from
the locked source. Extract `disk-archive` from the release archive to verify its
SBOM attestation. Preserve the notices when redistributing the archive and follow
the CC-BY-SA-4.0 share-alike terms when redistributing adaptations of the data.

The isolated fuzz workspace has its own committed lockfile and cargo-deny gate.
CI installs cargo-fuzz 0.13.2 and nightly-2026-10-20, distinct from the workspace
and Verus compilers. The explicit comparison tool uses TruffleHog 3.99.2 release
archives with checked SHA-256 (Linux x86_64/macOS arm64); it is test tooling only,
not a production dependency, and credential verification/update checks are off.

## SQLite state-writer admission

The async shell uses registry `rusqlite 0.41.1` with defaults disabled and only
`libsqlite3-sys`/`bundled` enabled. The lockfile admits `libsqlite3-sys 0.39.1`,
`fallible-iterator 0.3.0`, `fallible-streaming-iterator 0.1.9` and the native build
helper `vcpkg 0.2.15`; existing registry identities and immutable Git pins remain
unchanged. Bundled SQLite avoids an ambient system-library version dependency;
loadable extensions and the default alternate backends are not enabled. One bounded
blocking writer owns the connection. Re-run license/advisory/feature checks,
SQLite durability/resume regressions and every workspace SBOM on upgrades. No new
advisory, license or duplicate-version exception is introduced for this layer.

The SQLite security update for
[RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459) upgrades
only `rusqlite` and `libsqlite3-sys`. The latter bundles SQLite 3.54.1, above the
patched floor of 3.54.0 for mismatched database/WAL page sizes exposing stale
page-cache memory. Upstream's current
[rusqlite 0.41.1 release](https://github.com/rusqlite/rusqlite/releases/tag/v0.41.1)
and the registry crate's bundled SQLite version were checked for this change.
No system-SQLite substitution, SQLCipher feature, advisory exception, or runtime
state migration is introduced. Keep the bundled SQLite floor patched on future
upgrades and rerun state durability/resume and complete supply-chain gates.

## October 2026 security patch floor

The archiver and storage require Tokio >=1.54.1 and the workspace lockfile pins
1.54.1: [RUSTSEC-2026-0384](https://rustsec.org/advisories/RUSTSEC-2026-0384)
affects 1.54.0's multi-threaded Interval timer with a data race/use-after-free.
Both workspace and isolated fuzz lockfiles pin ctutils 0.4.4 for
[RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385), which fixes
non-constant-time masks and u128 comparisons. The patched, non-yanked registry
releases and advisory ranges were checked on 2026-10-23. These are precise
security updates only; all other registry, immutable Git and vendor identities
are retained, with no advisory exception. Keep both graphs on patched versions
and rerun admission, runtime regressions and full gates on future upgrades.

[RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387) (crypto-bigint
<0.7.6 timing variability) reached the graph only through `aws-sigv4`'s optional
SigV4A signer (`p256`/`ecdsa`, plus a direct crypto-bigint 0.5 dependency with no
patched 0.5 release; aws-sigv4 1.6.3 still requires it). The vendored transfer-manager
workspace manifest enabled `aws-sdk-s3/sigv4a`; the archiver never uses SigV4A
(multi-region access points). The admitted manifest patch now also removes that
feature (`scripts/policy.py` and `vendor/transfer-manager/provenance.json`), so the
SigV4A crypto stack is absent from the lockfile. No advisory exception is added.
Re-enabling SigV4A requires a patched signer stack first.

## Separate compiler and verifier pins

The workspace stable pin belongs to the normal build. `tools/verus.env` pins Verus
0.2026.10.18.7d82994, its Rust 1.99.1 and rustup 1.29.1, with release-asset SHA-256 values for
macOS arm64 and Linux x86_64. Installer downloads are checked before execution/extraction and live
under `DISK_ARCHIVE_TOOLS_DIR` or the XDG data directory. Installers are development tooling only,
never runtime configuration. They do not modify shell profiles or the workspace compiler pin.

`crates/verified` has zero normal/build/dev dependencies; validate that from Cargo metadata as
well as the manifest. The Verus release includes its own trusted vstd and solver, distinct from
Cargo dependencies. Upgrades must re-run the positive proof, negative control, pinned-compiler
reference tests, and eventually all production-connected proofs. No missing-verifier success path.

## Native and crypto prerequisites

Use C/C++17-capable compiler, make, CMake, Boost headers, Ragel and pkg-config. macOS:
`brew install cmake boost ragel pkgconf` plus Xcode Command Line Tools. Ubuntu:
`apt-get install build-essential cmake libboost-dev ragel pkg-config`. Force Vectorscan source
builds via `build-from-source` and set `VECTORSCAN_OFFLINE=1` to prevent its archive fetch.
Cargo dependency fetches are separate; `cargo --offline` and that environment variable do not
sandbox all build scripts. Cache dependencies ahead of an actually network-denied build test.

Select AWS-LC for rustls, not an additional ring provider, unless a reviewed compatibility
exception requires it. Detection-only Kingfisher rules already depend on AWS-LC. Audit resolved
features when integrating: validation, credential subprocess providers, unsolicited network
behavior and duplicated crypto providers must not arrive through transitive defaults.

## CI build-artifact reuse

CI uses actions/cache v6.1.0 at
55cc8345863c7cc4c66a329aec7e433d2d1c52a9 (upstream release checked with gh).
Exact keys include OS/architecture, ref, compiler/native-tool fingerprint,
workspace or nightly-ASan profile, lockfile, toolchain/manifests and native build
inputs. Workspace v3 permits cross-CPU reuse only for Vectorscan/sys 0.1.4 with
exactly `build-from-source`: that recipe disables CPU-native/SIMD specialization
and builds generic SSE4.2/NEON code. Custom compiler/flag overrides or other
features/versions retain the CPU fingerprint; perf and nightly/ASan always retain
it. A fallback may omit only the final full-lock digest: compiler, native closure
(locked Vectorscan/sys and all recursive build dependencies, including checksums/
git identities), flags, profile and native manifests/build scripts remain identical. Restore prefixes name only the current ref and reviewed main;
no arbitrary feature/PR ref can supply a fallback. Fork PRs neither restore nor
save. Native closure ambiguity/missing identities fail instead of broadening keys.
Rust-only lock churn can reuse native artifacts; all Rust fingerprints and gates
still run. Workflow-only edits no longer invalidate workspace builds. Workspace
and nightly ASan remain separate.

Only registry archives/index/sources, public dependency git databases/checkouts
and selected compiled dependency/native directories are cached. Preserving source
mtimes avoids recompiling C++ after every extraction. The workspace cache retains
Cargo build-script stdout (`output`) because Cargo reads its directives to decide
freshness and locate link inputs. Vectorscan CMake intermediates, build stderr/log
files, runtime fixtures/logs/traces/SBOMs/credentials and fuzz corpora are excluded.
Nightly fuzz artifacts use a separate key and paths.
Every hit still runs all gates. A hit is reuse evidence, not a fresh build
or runtime-performance measurement; retain the first uncached CI result as cold
build proof. This saves native rebuild time, not scanner runtime.

`task check` uses line-table debug information for workspace code and no dependency
DWARF, retaining Rust debug assertions/overflow checks. The pinned Vectorscan build
script compiles the same bundled C++ with its optimized MinSizeRel recipe so repeated
full-catalog initialization is not CPU-bound on unoptimized native code. CI disables
incremental builds and strips debug symbols, not LLVM coverage counters/maps. CLI,
parity, fixture export and collector builds use the same all-feature
workspace graph. Coverage uses Cargo's separate build directory support to share
third-party Rust/native artifacts, while `RUSTC_WORKSPACE_WRAPPER` gives instrumented
workspace artifacts distinct hashes. It still runs the full instrumented test suite
and actual collector. Each invocation has a fresh temporary profile/report directory;
only current Cargo-selected workspace executables enter the report. Fresh test and
collector profiles, the collector's source in LCOV, and the unchanged 90% line gate
are mandatory. Temporary coverage files are removed on success or failure. Production
Verus proofs, all semantic mutations, cfg-divergence controls, ordinary nextest/doc/
Python tests and golden parity remain mandatory; no result is memoized.

## Recoverable sealing primitive (issue 41)

`disk-archive-sealing` adds direct edges only to packages already in the lockfile:
`aws-lc-rs =1.19.0` (Apache-2.0 OR ISC, aws/aws-lc-rs; direct defaults disabled,
`aws-lc-sys` and `alloc` selected), `base64 =0.23.1` (the scanner's version, MIT OR
Apache-2.0), `rustix 1.1.6` with `fs`/`process` (as in the archiver) and `zeroize`.
Dev-only edges are the workspace scanner, `serde_json` and `tempfile`. On 2026-11-30
`cargo tree -e features -i aws-lc-rs` showed the same resolved set before and after
(`alloc`, `aws-lc-sys`, `default`, `prebuilt-nasm`, `ring-io`, `ring-sig-verify`). No
package, advisory, license or duplicate-version exception was added. The crate is not
a dependency of the archiver; [ADR 008](adr/008-recoverable-span-sealing.md) records
what must be decided before it is. Recheck the AEAD and RNG APIs whenever `aws-lc-rs`
moves through rustls or catalog updates.

## Required production admission evidence

Run cargo-deny, unused-dependency checks, the immutable-git policy and feature-graph checks.
Generate and validate CycloneDX for every workspace member; attest release SBOMs. Standalone
spikes are deliberately outside the production workspace/SBOM and are not a backdoor to runtime
use. Adding a spike dependency to the application requires updating its allowlists, licenses,
SBOM, feature checks and tests in that same PR. Track upstream security fixes through normal
dependency-update PRs; do not equate a frozen lockfile with a maintenance plan.
