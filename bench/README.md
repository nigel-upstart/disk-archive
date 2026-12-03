# Performance harness — implementation in progress

**Owner:** repository maintainer · **Status:** partial; no active baseline, candidate under review
**Last updated:** 2026-12-01 · **Links:** issue #7, [first baseline review](../docs/perf-baseline-review.md)

## Measurements and corpus

The metrics foundation comes from actual merged main. A counter is an observation,
not a syscall tracer or an inferred zero. G owns actual snapshot/rewrite/spool
write-byte/lifetime instrumentation; I owns mock HTTP request/payload observation.
Until those adapters supply complete data, the harness must fail rather than report
unused byte/request/temp fields as measured zeros. The collector now consumes actual merged G/F source at `204034c3`, with no copied
development implementation or external path dependency. Actual Cargo validation
has passed the native pipeline with SQLite and the vetted SDK/local HTTP mock,
including independent verification of 89 archives and one unchanged blocked source.
Functional debug/coverage checks are not hosted release performance evidence.

The seeded generator produces 89 files / 7,029,003 bytes, capped at 8 MiB, with many
small records, near-1 MiB JSONL records, a 4 MiB multi-record file and synthetic
PEM/env plants. Revision `agent-jsonl-v2` puts spaces around GitHub plants so catalog
word boundaries remain valid. The independently generated manifest records offsets
and lengths, not findings. Existing directories are never overwritten. This is a
heuristic synthetic workload, not a production distribution. Known encoded secrets
must be safely removed or blocked/retained, never relabeled as throughput successes.

Criterion 0.8.2 and Gungraun 0.20.0 are exact development pins; plotting/Rayon defaults
are disabled. The core kernel calls real PlanBuilder/redaction and asserts actual replacements.
The new `components` feature registers the full 502-rule scanner over a fixed buffer
and a gzip/SHA256 primitive composition with the production library/settings. That
composition excludes storage admission, file I/O, CRC64 and SDK work; it is not full
UploadPreparer or E2E throughput. Native catalog setup/teardown is outside the scanner
measurement. Both harnesses use the same fixed buffers and explicit simulated cache
geometry. Both harnesses compile under strict all-target/all-feature Clippy. Native scanner
and gzip/hash functional controls pass under actual Cargo; real Criterion/Callgrind
measurements still require the hosted Linux job.
`task bench` runs Criterion; Callgrind belongs on Linux CI, not macOS arm64. No extra
release/profiling builds are required by default. Full hooks and review remain owed.

## Counter semantics

`process_spawns`, archive `bytes_uploaded` and normalized per-object `requests` are
semantic-exact counters, independent of hardware. Missing counters never become
zero. Process spawns must always be zero, including private/bootstrap runs. Payload
bytes must come from actual archive request bodies, including retry attempts, not
ExpectedUpload/header size guesses. Manifest/control bodies and wire framing have
separate advisory totals: variable operational metadata is not archive payload.

Request identities use independent corpus ordinals and semantic manifest chunk
indices, never completion order, upload IDs or manifest nonces. `counters.py` maps
observed object bindings one-to-one to stable `single|multipart/archive-N` and
`single/manifest-N` keys. Unknown requests, aliases and class contradictions fail;
normalization cannot discard an extra request.

The `transport` feature now provides a bounded outer HTTP proxy and compiles the
preserved AWS-chunk parser. It accepts only literal loopback HTTP destinations;
unknown routes and duplicate/aliased bindings cannot emit a result. Body fragments
are counted as actually received, with AWS chunk headers/trailers excluded from
payload bytes. `wire_body_bytes` counts HTTP body framing, not TCP/TLS/header bytes.
Connections, route maps, and parser buffers have fixed bounds. A complete report
requires the production store to drain, proxy tasks to join, and independent
bindings to cover every observed route. An interrupted/poisoned observation fails
rather than returning zero. Byte-sink HTTP tests validate this mechanism only.

The `sdk` feature wraps the vetted MockS3 and clones its fixed fake client config,
replacing only the endpoint. Actual Cargo single/retry/6 MiB incompressible multipart
and independent-download controls pass on merged G, including ordinary production
UploadPreparer counters. Earlier manually linked development receipts are historical,
not final evidence. The bounded E2E corpus produces single uploads; the separate
multipart functional control is not multipart E2E throughput evidence.

`collectors/pipeline.rs` now executes all 502 native rules, actual G bounded pipeline,
SQLite, source rewrite/delete, H preparation/SDK and the measuring proxy. It copies
only the bounded generated corpus into a new owned temporary directory. An explicit
carrier-edge Unicode-escaped fixture has no admitted source mapping and must
remain byte-identical/Blocked with no upload intent. Interior mapped escapes have
separate scanner and archive-path redaction controls.
Independent corpus offsets certify preserved bytes outside plants and valid redaction
markers inside them; actual downloads certify gzip/source hashes and native-clean
output. Manifest root/index/data contents, ordered digests and all-history rows are
checked independently before semantic chunk bindings are supplied to the observer.
No request-order identities or unknown/unverified objects can enter the receipt.

Fresh-process development runs verified 89 archives/deletions and one retained
encoded fixture. These are actual pipeline observations, not final merged/hosted
acceptance, a noise study or a baseline. The measured process includes fixture setup,
cold catalog initialization and independent verification; cold catalog initialization
is also reported separately. Do not call these warmed-pipeline-only timings. The
collector is registered behind the `pipeline` feature using workspace-relative
dependencies only, validated on actual merged G `204034c3`. It hashes its own
executable and rejects a supplied digest mismatch. No development source copy is used.
`audit.py` reuses G's canonical process parser and requires a real Linux fork/exec
canary plus zero process attempts for the exact measured binary; no macOS/skipped
success path. This audit has not been executed yet.

`peak_temp_bytes` remains in the report's historical `exact` bundle but is a
**resource high-water bound**, not semantic equality. It counts logical simultaneously
live bytes in invocation-created production snapshot/rewrite/staging/gzip temporaries,
not physical blocks, quota reservations, persistent SQLite/WAL/state, corpus/mock
fixtures or preexisting orphan spools. Its ceiling is the reviewed
baseline's `resource_ceilings.peak_temp_bytes` when present. Otherwise it is that
baseline's recorded peak plus the policy's `[resources.peak_temp_bytes] tolerance`
(10%, issue #52), until #47 reviews a static envelope. A reviewed ceiling always wins,
even when it is tighter, so policy never raises a reviewed envelope. The decision
records `ceiling_source`. Lower peaks pass and never auto-tighten the ceiling. A confirmation run may have a different peak within the envelope; a peak
above it still fails. Confirmation must preserve true semantic counters.

## Comparison and bootstrap safety

A statistical regression needs the seeded 95% bootstrap interval of the new median
entirely above the tolerance-adjusted old median, then one confirming rerun. The
comparison CLI exits **75** while confirmation is required, never success. Instruction
and cache regressions never rerun. Policy controls bounded bootstrap rounds and
minimum sample count.

### Metric classes (issue #52)

Tolerances come from the ten-run unchanged-source study in
[the baseline review](../docs/perf-baseline-review.md). A metric is *advisory* when its
policy `kind` is `advisory` (sampled) or it sets `gate = "advisory"` (any kind). Advisory
metrics stay in reports and decisions (`advisory-regressed`, `gated=false`) but never
fail a check or request a refresh. "Spread" is (max − min) / min of the run medians.

| Class | Metrics | Rule | Why |
| --- | --- | --- | --- |
| Hard gate | `process_spawns` | Exactly 0, always | Zero-process invariant with an active strace canary |
| Hard gate | `requests`, `bytes_uploaded` | Exact match per slot and byte | Identical on unchanged source; a 26-byte shift in #42 was a real change |
| Hard gate | `redaction.Ir` | +2% | 0.00% spread across ten runs and three CPU models |
| Hard gate | `gzip_sha256.Ir` | +1% | 0.00% spread across ten runs and three CPU models |
| Hard gate | `redaction` cache events (`I1mr`, `D1mr`, `D1mw`, `ILmr`, `DLmr`, `DLmw`) | +2% | At most 0.03% spread |
| Hard gate | `gzip_sha256` cache events (same six) | +5% | 0.00% spread; headroom for harmless code-layout changes. Small counters (`DLmr` is 23) fail on their second extra miss |
| Guardrail | `scanner.Ir` | +3% | Two clusters ~0.66% apart on unchanged source |
| Guardrail | `wall`, `cpu_total` | +10%, same CPU/nproc only, one confirming rerun | ~1–1.5% same-CPU spread; ~36–38% across CPU models |
| Guardrail | `peak_rss_bytes` | +10%, same CPU/nproc only, one confirming rerun | 0.90% spread; the ~6% higher RSS of pre-#42 code is below this threshold and is not flagged |
| Guardrail | `peak_temp_bytes` | Recorded peak +10%, or a reviewed ceiling | ~1.7% spread (8,388,601–8,528,375) from two-worker overlap |
| Advisory | `cpu_user`, `cpu_system` | Reported only | `cpu_total` is the gated sum; `cpu_system` spread 82% at ~0.2 s |
| Advisory | `voluntary_context_switches`, `involuntary_context_switches` | Reported only | Host scheduling and thread wakeups (4% and 20% spread) |
| Advisory | `scanner` cache events (same six) | Reported only | Up to ~18% on the same binary and CPU until #46 establishes determinism |

Guardrails fail when exceeded; they are coarse, not warn-only. Statistical guardrails
follow the bootstrap and confirmation rule above. `bench/policy.toml` is the source of
truth for every threshold in this table. `bench/test_calibration.py` runs seeded
changes of the committed candidate through this policy and reads each threshold from
it. The thresholds come from a ten-run sample and do not guarantee that future runs never false-fail.

CPU time is gated as `cpu_total` (user + system, per issue #7). The `cpu_user` and
`cpu_system` components are kind `advisory`: sampled and reported (`advisory-regressed`
when their interval exceeds tolerance) but never gated, so redistribution between user
and kernel work is not a false regression.

CPU/nproc mismatch makes statistical metrics explicitly advisory with `gated=false`;
the summary never claims they passed a gate. Compiler/LLVM/flags/profile/target,
Valgrind/Gungraun/cache configuration or rules/corpus/workload mismatch requires an
explicitly reviewed refresh and fails public checks. CI never raises or captures a baseline automatically.

Public runs with no baseline **fail**, including a PR that deletes one. The only
exception is `--first-public-bootstrap`: a hosted Linux, public-main manual dispatch
with explicit `first_public_bootstrap` input, clean measured HEAD equal to reviewed
`origin/main`, full Git history and no baseline JSON anywhere in main's history.
It remains record-only and writes no baseline. Private runs remain record-only;
hosted visibility comes from the event, so omitting `--public` cannot downgrade a
public PR. The `perf` job checks baseline provenance and bootstrap eligibility after
checkout, before installing tools or measuring. Collection rechecks the conditions
and binds any bootstrap receipt to the measured main commit.

When the repository first goes public and `perf` reports `blocked-missing-baseline`,
a maintainer can run:

```sh
gh workflow run perf.yml --ref main -f first_public_bootstrap=true
```

Confirm the dispatch succeeded with `bootstrap-record-only` and review the sanitized
`performance-metadata` artifact. Its `current.json` is a **candidate**, not an active
baseline. Explicit approval and a separate baseline activation are required to make
normal public runs pass; ordinary PRs cannot install their own ceilings. Never use a
private-run ceiling or make missing baselines nonblocking.

`task bench:gate -- --current <report> --baseline <reviewed-baseline> --decision
<fresh-output>` compares collected metadata. `--summary` appends a status/gating
 table; input aliases/hard links and existing decision outputs are refused.
The draft `.github/workflows/perf.yml` runs on `ubuntu-24.04` with complete source
history. `bench/build.py` selects exact Cargo-emitted executables; `kernels.py`
runs real Callgrind through Gungraun in an owned temporary directory and reads
only the seven numeric events from Gungraun's own versioned JSON summaries
(schema v7, one fresh single-part summary per kernel); it no longer parses
Callgrind profile files. `run.py` binds those receipts to the same clean source/toolchain
and binaries, requires the positive strace canary, then gathers ten fresh-process
pipeline resource samples. A timing regression triggers one new resource population;
deterministic kernels are never rerun. Only sanitized metadata is uploaded, not
corpora, archives, local build-path receipts, raw strace or Callgrind profiles.
The release cache keys retain compiler/native compatibility and hash build inputs,
not unrelated workflow edits. A separate main-populated cache holds just the pinned
`gungraun-runner` executable, version-checked before use. Fork PRs do not restore
these caches. Perf skips the hosted runner's SDK cleanup if at least 16 GiB are
already free. Reports and observations are never restored from caches: even a warm
run performs fresh Callgrind, pipeline, and syscall measurements.

Missing observations/public baselines fail closed; no workflow fallback weakens
public enforcement. Hosted PRs read ceilings from the immutable reviewed base tree,
never from a ceiling raised in their own diff. The source guard also compares the committed Git trees, then checks worktree
presence/content and aliases: copied worktree files cannot hide tracked deletion.
Creation, deletion, edits, renames, additional files and symlink aliases fail;
this collector cannot self-approve a baseline change. Bootstrap history checking
covers baseline JSON recursively, not only direct children.
The separately approved publication/promotion/ratchet workflow remains future work.
Completed public-main bootstrap runs and the first baseline candidate are reviewed in
[the first baseline review](../docs/perf-baseline-review.md), including the unchanged-source
false failures that still block a green gate. The repository is now public, but `perf` is
not a required check: the `protect main` ruleset is disabled and lists only `CI`.

Local explicit commands are `task bench:build -- --receipt target/perf-build.json`,
`task bench:kernels -- --build target/perf-build.json --output target/perf-kernels.json`
and `task bench:collect -- --build target/perf-build.json --kernels target/perf-kernels.json
--output target/perf`. Complete collection requires Linux, Valgrind and strace; macOS
can use the advisory comparison CLI, not a skipped-success full collection.

Actual merged-G Cargo validation has passed 160 Rust tests (zero skips), including
SDK/multipart and native controls, plus the normal and instrumented 89+1 collector.
All 78 Python controls pass locally and with `GITHUB_ACTIONS=true`; injected
orchestration controls are NOT hosted noise
or genuine regression-injection evidence. Current instrumented coverage is 94.65%
(6,330/6,688 lines), with the collector included rather than excluded. The first full
check exposed an unsupported report-only CLI argument; that command was corrected
without changing the all-feature test stage, exclusions or 90% floor. The corrected
complete `task check` passes, including 51 Verus proofs/negative controls, parity,
supply-chain gates and seven SBOMs. CodeRabbit's first exact-head review identified
a test-only ambient-hosted-environment dependency; a red reproduction and local/
hosted-environment controls validate its fix without downgrading production gates.
The CI-isolation fix's normal push hook and fresh exact-head review passed on
`98eec4b`. Self-review then exposed the deleted-baseline gap; its red reproduction
and source-only guard controls pass, but the new guard still needs a commit hook,
fresh review and full new-head push/CI. That draft head is not mergeable. Its push CI has also failed the Linux functional
collector check after the Python controls; the previous generic diagnostic does
not establish the failing phase. The helper now emits only an allowlisted phase,
optional executable byte size and numeric exit status—never argv, exception text
or child output. Self-hashing streams the complete regular executable bounded by
its observed metadata size, rather than rejecting an otherwise valid Linux debug
image above an arbitrary 512 MiB cutoff. The cutoff is a possible blocker, not a
proven explanation of the old CI failure; new Linux evidence is still required.
The first hosted release build and real Criterion runs passed, but Callgrind failed
before a complete event receipt. Only allowlisted failure categories, exit codes
and observed output-file counts are now exposed; raw tool output is not forwarded
or persisted. Successfully compiled release inputs can be cached even when a later
measurement fails, with unchanged trusted-ref/compiler/native-key restrictions;
this neither marks the measurement green nor caches runtime inputs/reports.
Required-check activation, baseline approval/ratchet wiring and the throwaway regression
PR remain pending. The [first baseline review](../docs/perf-baseline-review.md) records
ten historical unchanged-main hosted runs (one candidate plus nine reruns), including
false failures; the zero-failure noise acceptance remains unmet.
Unit controls do not satisfy those acceptance criteria or close issue #7.

## Backpressure and worker-stall check (issue #3)

`task bench:responsiveness -- --output PATH` is record-only. It does not read
`bench/baseline`, `policy.toml` or `gate.py`, and it never writes or activates a
baseline. It builds `perf-pipeline` with the `responsiveness` feature and
`RUSTFLAGS=--cfg tokio_unstable` into `target/responsiveness`. The perf-gate binary,
its receipt bytes and its build cache stay as they are. Without both the feature and
the cfg, the collector is the ordinary gate collector.

The run uses the same seeded corpus, pipeline options and budgets as the gate. In
addition, the loopback proxy delays every request by `mock_delay_ms`, so uploads are
the bottleneck. The synthetic mock and proxy run on a separate runtime. Limits are
fixed in `bench/responsiveness.toml` *before* any measurement; the evidence records
the commit that last changed that file.

- **Bytes.** `peak_reserved_spool_bytes` is the peak of recorded gzip-spool reservations
  (64 KiB units) across every `UploadPreparer` clone. It covers prepared uploads waiting
  in queues plus uploads in flight. It never exceeds the budget, because the disk
  semaphore caps the holdings. It is a lower bound on the semaphore's true peak, since
  acquiring and recording are separate steps. `peak_temp_bytes` is the peak of logical
  snapshot, rewrite and spool bytes. Both are logical admission bytes, not RAM. Peak
  live items must equal `4 * (workers + queue) + 1`, which shows every queue was full.
  The SDK transfer-manager memory budget is enforced by the SDK; its peak is not
  observable here. Process peak RSS comes from `bench/observe.py` and is reported
  separately. Queue and byte limits are not an RSS guarantee.
- **Stalls.** Tokio `on_before_task_poll`/`on_after_task_poll` hooks time every
  runtime-worker poll during `pipeline::run` and read Tokio's per-poll schedule latency
  (scheduled to poll start). Blocking-pool jobs are not task polls and are excluded.
  The hooks only update atomics, so there is no buffer that can drop samples. The run
  fails on any unbalanced, missing or dropped sample, or if the hook count is below
  Tokio's own `worker_poll_count`. Histogram bounds are exact, so threshold fractions
  are exact counts, not interpolated percentiles.

`crates/archiver/tests/pipeline.rs` separately makes a 2 × 64 KiB spool budget the
binding limit in the slow-store test. It holds the first upload until that budget is
fully reserved while every upstream stage owns an item.
