# First performance baseline review

**Owner:** Maintainers · **Status:** Candidate prepared; activation blocked on unchanged-source false failures
**Last updated:** 2026-12-01 · **Links:** [issue 7](https://github.com/nigel-upstart/disk-archive/issues/7), [harness](../bench/README.md), [policy](../bench/policy.toml)

This document reviews the first public-runner baseline candidate. It also records why the
current `perf` checks fail and the unchanged-main noise evidence. It does not change the gate,
policy tolerances, `noise_study_complete` or `resource_ceilings`. The candidate it describes,
`bench/candidates/run-46541408370.json`, is a byte-identical copy of one sanitized hosted
`current.json`. It is stored **outside** `bench/baseline/` on purpose: the gate selects any file
there automatically, so this candidate stays inactive and `first_public_bootstrap` stays eligible.
CI did not write or raise it.

## Why current `perf` checks fail

The repository is public and `bench/baseline/` is empty on `main`. Every push and pull-request
run therefore stops in `bench/preflight.py` with `blocked-missing-baseline` before measuring.
Examples: push [46521848306](https://github.com/nigel-upstart/disk-archive/actions/runs/46521848306)
and PR [46517163634](https://github.com/nigel-upstart/disk-archive/actions/runs/46517163634).
This is the intended fail-closed behavior, not a harness defect.

A future activation pull request that moves a candidate into `bench/baseline/` will fail its
own `perf` check, by design. Hosted PR runs read ceilings only from the base tree, and
`reviewed_baseline` rejects any PR that creates, edits or deletes `bench/baseline/**/*.json`.
The separately reviewed promotion workflow described in issue 7 does not exist yet
([#49](https://github.com/nigel-upstart/disk-archive/issues/49)). Merging such a change also
permanently disables `first_public_bootstrap`, because bootstrap requires that no baseline JSON
exists anywhere in `main` history. PR #50 was squash-merged after removing its intermediate
baseline placement; this kept that intermediate JSON out of `main` history. An eventual
activation intentionally ends bootstrap eligibility.

## Reconciliation after PR #50

[PR #50](https://github.com/nigel-upstart/disk-archive/pull/50) was squash-merged as
`95bb7a703377c348532353b77aae55507de40c50` on 2026-12-01, from head `581c18f`.
It committed the inactive candidate and partial study. The final study in local commit
`5cb38d6` had not been pushed before that merge; the complete ten-run results below
are the missing evidence. The old merged branch is preserved; this documentation is
published separately from current `main`.

Current `main` at review was `95bb7a7`. Since the study source `c2964b8`, #43 added
an unused sealing crate and changed `Cargo.lock`; #50 added documentation and the candidate.
Source inspection alone is insufficient to declare the old artifact valid for this code.
The fresh public-main bootstrap [46575536056](https://github.com/nigel-upstart/disk-archive/actions/runs/46575536056)
measured clean `95bb7a7`. Its worker and Callgrind binary hashes, compiler/tools/flags,
workload, runner image, CPU/nproc, memory and kernel match the candidate exactly; only
`source_commit` differs in the report fingerprint. The production CLI still exits 1 against
the candidate: `peak_temp_bytes` is 8,528,373 versus its 8,492,041 recorded ceiling. This separately verified
current-main result is **not** an eleventh unchanged-`c2964b8` run or a regression self-test.
Future source/toolchain changes require fresh provenance review.

PR #50's `check`, fuzz, isolated Verus and both profiling builds passed. Its `perf` check
[46551117487](https://github.com/nigel-upstart/disk-archive/actions/runs/46551117487)
and the post-merge push [46575363074](https://github.com/nigel-upstart/disk-archive/actions/runs/46575363074)
failed at missing-baseline preflight. The successful manual bootstrap above is record-only;
it does not establish a passing enforcing gate.

## Candidate provenance

The candidate-selection rule was fixed before any results were seen: the **first** fresh
`first_public_bootstrap` run on the reviewed `main` head is the candidate, and the following
runs on that same head are noise evidence. `main` moved twice during the study (#42 changed
redaction code and #44 changed storage/archiver code), so earlier candidates were discarded
as stale rather than reused for newer code.

| Field | Value |
| --- | --- |
| Run | [46541408370](https://github.com/nigel-upstart/disk-archive/actions/runs/46541408370) (`workflow_dispatch`, `first_public_bootstrap=true`, mode `bootstrap-record-only`) |
| Source | `main` @ `c2964b88ce2fcfdaf3a763c9a13bce2c5816230f`, `source_dirty=false` |
| `current.json` SHA-256 | `11faae358a5f5ab0bc85b3abb654c9ac91f53b5c788cee8d97acc62c8c00d4b1` (`bench/candidates/run-46541408370.json` is byte-identical) |
| Runner | `ubuntu24` image `20261122.23.1`, kernel `7.0.0-1018-aws`, Intel Xeon 6975P-C, `nproc` 4, memory 16,464,277,504 bytes |
| Compiler/tools | rustc 1.99.0, LLVM 23.1.1, `x86_64-unknown-linux-gnu`, profile `release`, flags digest `b7a16a19…`, valgrind 3.22.0, gungraun-runner 0.20.0 |
| Workload | rules `98b67a02…`, corpus revision `8d31a81e…`, 2 workers / 2 CPU jobs / queue 2 |
| Binaries | pipeline `de2ec650…`, Callgrind benchmark `47a3d332…` |
| Exact counters | 0 process attempts (strace canary 2), 184 requests, 2,714,113 archive bytes, peak temp 8,492,041 |

The file has no corpus contents, plant values, local paths or credentials: only numeric
samples, counters, hashes, request slot names and the public fingerprint above.

Superseded starting evidence: [46514564497](https://github.com/nigel-upstart/disk-archive/actions/runs/46514564497)
measured `374366a`. Its binaries equal those of `3a06b31`, but #42 later changed measured
redaction code (`redaction.Ir` 128,379,398 → 48,788,256; `bytes_uploaded` 2,714,139 →
2,714,113). Replaying a `3a06b31` report against this candidate fails every `redaction.*`
metric and `bytes_uploaded`. That is a real code difference, not a self-test.

## Noise study

Every hosted report below was replayed against the candidate through the production CLI:
`python3 -B bench/gate.py --public --current <run> --baseline <candidate> --decision <new>`.
"Non-pass" means any status other than `unchanged`, `below-ceiling`, `at-ceiling`,
`advisory-incompatible` or `ratchet-suggested`.

| Run | Role | Commit | CPU model | peak_temp_bytes | scanner.Ir | scanner.D1mr | wall median s | cpu_total median s | Gate vs reference |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| [46541408370](https://github.com/nigel-upstart/disk-archive/actions/runs/46541408370) | candidate | `c2964b8` | Intel(R) Xeon(R) 6975P-C | 8,492,041 | 157,713,317 | 109,691 | 5.273 | 5.927 | — |
| [46544540304](https://github.com/nigel-upstart/disk-archive/actions/runs/46544540304) | noise | `c2964b8` | Intel(R) Xeon(R) 6975P-C | 8,492,041 | 157,712,957 | 109,724 | 5.329 | 6.017 | exit 0 |
| [46546836291](https://github.com/nigel-upstart/disk-archive/actions/runs/46546836291) | noise | `c2964b8` | Intel(R) Xeon(R) 6975P-C | 8,528,366 | 157,711,326 | 128,618 | 5.327 | 5.985 | exit 1: `peak_temp_bytes`, `scanner.D1mr` |
| [46548983750](https://github.com/nigel-upstart/disk-archive/actions/runs/46548983750) | noise | `c2964b8` | Intel(R) Xeon(R) 6975P-C | 8,492,041 | 158,411,270 | 109,580 | 5.329 | 5.985 | exit 0 |
| [46551123753](https://github.com/nigel-upstart/disk-archive/actions/runs/46551123753) | noise | `c2964b8` | INTEL(R) XEON(R) PLATINUM 8573C | 8,391,154 | 158,753,034 | 109,303 | 7.284 | 8.064 | exit 1: `scanner.DLmw` |
| [46555273403](https://github.com/nigel-upstart/disk-archive/actions/runs/46555273403) | noise | `c2964b8` | AMD EPYC 7763 64-Core Processor | 8,421,877 | 157,713,865 | 109,519 | 7.180 | 7.942 | exit 0 |
| [46559192743](https://github.com/nigel-upstart/disk-archive/actions/runs/46559192743) | noise | `c2964b8` | Intel(R) Xeon(R) 6975P-C | 8,491,516 | 157,713,534 | 109,594 | 5.324 | 5.975 | exit 0 |
| [46561198533](https://github.com/nigel-upstart/disk-archive/actions/runs/46561198533) | noise | `c2964b8` | AMD EPYC 7763 64-Core Processor | 8,421,870 | 158,410,538 | 109,349 | 7.180 | 7.967 | exit 0 |
| [46563837371](https://github.com/nigel-upstart/disk-archive/actions/runs/46563837371) | noise | `c2964b8` | AMD EPYC 7763 64-Core Processor | 8,421,870 | 158,410,822 | 109,258 | 7.232 | 8.039 | exit 0 |
| [46566412920](https://github.com/nigel-upstart/disk-archive/actions/runs/46566412920) | noise | `c2964b8` | Intel(R) Xeon(R) 6975P-C | 8,491,516 | 157,709,039 | 121,044 | 5.277 | 5.950 | exit 1: `scanner.D1mr` |

**Result:** 3 of 9 unchanged-`main` noise runs fail against the candidate (10 runs on `c2964b8` including the candidate).

| Metric | Min of run medians | Max of run medians | Spread |
| --- | ---: | ---: | ---: |
| `cpu_system` | 0.159091 | 0.289986 | 82.28% |
| `cpu_total` | 5.92669 | 8.0641 | 36.06% |
| `cpu_user` | 5.76192 | 7.81357 | 35.61% |
| `gzip_sha256.D1mr` | 6305 | 6305 | 0.00% |
| `gzip_sha256.D1mw` | 9937 | 9937 | 0.00% |
| `gzip_sha256.DLmr` | 23 | 23 | 0.00% |
| `gzip_sha256.DLmw` | 5765 | 5765 | 0.00% |
| `gzip_sha256.I1mr` | 537 | 537 | 0.00% |
| `gzip_sha256.ILmr` | 508 | 508 | 0.00% |
| `gzip_sha256.Ir` | 6.23732e+06 | 6.23732e+06 | 0.00% |
| `involuntary_context_switches` | 252 | 303 | 20.24% |
| `peak_rss_bytes` | 1.29808e+08 | 1.30982e+08 | 0.90% |
| `redaction.D1mr` | 202233 | 202234 | 0.00% |
| `redaction.D1mw` | 147696 | 147698 | 0.00% |
| `redaction.DLmr` | 6242 | 6242 | 0.00% |
| `redaction.DLmw` | 66854 | 66854 | 0.00% |
| `redaction.I1mr` | 5597 | 5598 | 0.02% |
| `redaction.ILmr` | 3514 | 3515 | 0.03% |
| `redaction.Ir` | 4.87883e+07 | 4.87883e+07 | 0.00% |
| `scanner.D1mr` | 109258 | 128618 | 17.72% |
| `scanner.D1mw` | 92518 | 94378 | 2.01% |
| `scanner.DLmr` | 39423 | 39464 | 0.10% |
| `scanner.DLmw` | 21743 | 23862 | 9.75% |
| `scanner.I1mr` | 1842 | 1870 | 1.52% |
| `scanner.ILmr` | 1189 | 1192 | 0.25% |
| `scanner.Ir` | 1.57709e+08 | 1.58753e+08 | 0.66% |
| `voluntary_context_switches` | 5735 | 5966.5 | 4.04% |
| `wall` | 5.27267 | 7.28393 | 38.15% |

Replaying every ordered pair of these ten runs (90 comparisons) instead of only against the
candidate fails 60 pairs. Non-pass counts: `peak_temp_bytes` 40, `scanner.DLmw` 23,
`scanner.D1mr` 17, `scanner.D1mw` 1. No pair failed on a redaction or gzip/SHA256 kernel, a
semantic counter, or a sampled time/rusage metric (`wall`, `cpu_total`, `peak_rss_bytes`,
context switches) where that metric was gated. Pairs with different CPU models (Intel Xeon
6975P-C, Intel Xeon Platinum 8573C, AMD EPYC 7763) report those sampled metrics as
`advisory-incompatible`, as designed. The spread table above mixes CPU models, so its time
spreads are cross-hardware, not same-CPU noise.

### Artifact verification and replay

On 2026-12-01 all ten artifacts were downloaded again. Each GitHub run is a successful,
public-repository `workflow_dispatch` on `main` at `c2964b8`, attempt 1. Runs were sequential
without overlap. Each downloaded ZIP's SHA-256 matched GitHub's artifact `digest`; each
report binds clean source to that run. All reports have the same compiler, flags, cache,
rules/corpus/workload, runner image version, `nproc=4`, worker and Callgrind binary hashes.
Each contains ten resource samples, complete application observations and a positive
process-audit canary with zero production process attempts. CPU models vary as shown above.
The committed candidate matches its downloaded `perf/current.json` byte for byte.

| Run | `performance-metadata` artifact ID | ZIP SHA-256 |
| --- | --- | --- |
| 46541408370 | 15437681939 | `7baa509cb737b8a445887cafa7d055e22279913dc83b4233d352678103cbd474` |
| 46544540304 | 15437554347 | `d99c0c51928886e733ccaceea2a4575182d0e629436eba3a77ddc4acc4b74bf2` |
| 46546836291 | 15440880354 | `60913161bcc61360e4ac7f5910582da012eb5f83ac5107e476fb49f946c377ef` |
| 46548983750 | 15440583415 | `6ac08ffbad9995555fe6f140896e461dad9ad0b543c5220cf09ad143e4d4f4f1` |
| 46551123753 | 15443475742 | `cd8aea63272c6d25f165857fecb670f9ba4f2d5d2ac6edf20701720374ef5fcc` |
| 46555273403 | 15445095897 | `8bf4fb8ac73ff911759ee4595040715053607ea1dfec0e0241adea59f97e242c` |
| 46559192743 | 15445652233 | `24f22c1d7f1528101ba170c3813ad318c42a3460e82e18619e7427c702f4f66c` |
| 46561198533 | 15447121720 | `e08239b61aee8eeb33b955e2a36216d5706f56a9b3af6ad95ec97fc6c5437e28` |
| 46563837371 | 15448985008 | `a0befc66175415c5f780d68dc834d1b55c3f89717d134e2cf9e713eee6d17f10` |
| 46566412920 | 15447988404 | `73d99495cc6b815990ce5825deeaef61c6cef48969e4d427de1154daf5dbaefd` |
| 46575536056 | 15453163434 | `7378658a224e8aae68d222d3259655181fc8628a022b3c5cbda8d983a1e2f910` |

The last row is the separate current-main check, excluded from the ten-run statistics.
For each artifact, download `gh api repos/nigel-upstart/disk-archive/actions/artifacts/<id>/zip`
to a fresh ZIP, verify its digest above, and extract `perf/current.json`.
Replay the production CLI shown above against the committed candidate; repeat with each
historical report as baseline and every other historical report as current (90 ordered
pairs, distinct new decision paths). `bench/gate.py`, `bench/compare.py` and `bench/policy.toml`
are unchanged between `c2964b8` and reviewed `95bb7a7`; the replay uses those production files.
No reconstructed samples, confirmation reruns or adjusted ceilings were substituted.
Artifact retention is finite; hashes establish identity, not permanent availability.

### Supplementary same-binary evidence

These runs measured older source with one shared binary per commit. They are gated against the first run on the same commit, so they show run-to-run variance only, not this candidate's validity.

| Run | Role | Commit | CPU model | peak_temp_bytes | scanner.Ir | scanner.D1mr | wall median s | cpu_total median s | Gate vs reference |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| [46531762588](https://github.com/nigel-upstart/disk-archive/actions/runs/46531762588) | reference | `3a06b31` | Intel(R) Xeon(R) 6975P-C | 8,527,858 | 158,410,193 | 109,544 | 5.378 | 6.055 | — |
| [46535452675](https://github.com/nigel-upstart/disk-archive/actions/runs/46535452675) | same source | `3a06b31` | Intel(R) Xeon(R) 6975P-C | 8,492,041 | 157,734,885 | 109,612 | 5.327 | 5.996 | exit 0 |
| [46537809110](https://github.com/nigel-upstart/disk-archive/actions/runs/46537809110) | same source | `3a06b31` | Intel(R) Xeon(R) 6975P-C | 8,405,504 | 157,737,000 | 128,462 | 5.377 | 6.031 | exit 1: `scanner.D1mr`, `scanner.D1mw` |

## Conclusions

- The redaction and gzip/SHA256 kernels, the semantic counters and the zero-process
  invariant are stable on unchanged source.
- The scanner Callgrind kernel is **not deterministic** on unchanged source with the same
  binary, including on the same CPU model ([#46](https://github.com/nigel-upstart/disk-archive/issues/46)).
- `peak_temp_bytes` varies between runs, so a recorded-peak ceiling false-fails whenever
  the candidate is not the population maximum ([#47](https://github.com/nigel-upstart/disk-archive/issues/47)).
- Activating this candidate as-is would make unchanged PRs fail. The gate was not
  weakened to hide this: tolerances, `noise_study_complete = false` and the absent
  `resource_ceilings` are unchanged. Any calibration is an owner decision in those issues.

## Gate calibration replay (issue 52, 2026-12-01)

[Issue 52](https://github.com/nigel-upstart/disk-archive/issues/52) later changed the
gate policy. The sections above describe the earlier policy and stay as recorded. The new
classes and thresholds are in the [harness README](../bench/README.md#metric-classes-issue-52).
In summary, runner-noise rusage and scanner cache sub-counters are advisory. `scanner.Ir`
(+3%), same-CPU `wall`/`cpu_total` (+10%), `peak_rss_bytes` (+10%) and `peak_temp_bytes`
(recorded peak +10% without a reviewed ceiling) are coarse guardrails that still fail.
Exact counters and the redaction/gzip_sha256 kernels (`Ir` +2%/+1%, cache events +2%/+5%)
are hard gates. The candidate stays inactive in `bench/candidates/`. `noise_study_complete`,
`bench/baseline/` and `resource_ceilings` are unchanged. Activation remains the reviewed
path in [#49](https://github.com/nigel-upstart/disk-archive/issues/49), and the envelope
remains [#47](https://github.com/nigel-upstart/disk-archive/issues/47).

The same artifacts were downloaded again and their ZIP digests matched the table above.
Each was replayed through the production `python3 -B bench/gate.py --public` with the
new policy. Results are by exit code: 0 passes; 1 and 75 (rerun required) do not.

| Population | Comparisons | Exit 0 | Exit 1 or 75 | Previous policy |
| --- | ---: | ---: | ---: | --- |
| Ten `c2964b8` runs, every ordered pair | 90 | 90 | 0 | 60 failing pairs |
| Nine `c2964b8` noise runs vs the committed candidate | 9 | 9 | 0 | 3 failing |
| Current-main `95bb7a7` run 46575536056 vs the candidate | 1 | 1 | 0 | exit 1 (`peak_temp_bytes`) |
| Three same-binary `3a06b31` runs, every ordered pair | 6 | 6 | 0 | 5 failing (`peak_temp_bytes`, `scanner.*` cache) |

The scanner cache counters still drift on unchanged source. In the 90 pairs they report
`advisory-regressed` for `scanner.DLmw` (23 pairs), `scanner.D1mr` (17) and `scanner.D1mw`
(1), with `gated=false`. No pair reached a `wall`, `cpu_total` or `peak_rss_bytes`
confirmation. Zero false failures in this population does not mean future runs will
never false-fail. #46 still owns scanner determinism.

Real-change control: each `3a06b31` report used as current against the `c2964b8` candidate
still exits 1. The failures are `bytes_uploaded` and all seven `redaction.*` counters (the
#42 redaction change), and `peak_rss_bytes` needs confirmation in the two runs that measured
~6% higher RSS. Seeded controls in `bench/test_calibration.py` cover the rest. They mutate a
copy of the committed candidate under the production policy and assert exit 1 for each case:
- exact-invariant mismatches;
- stable kernel counters one event above threshold;
- `scanner.Ir` above +3%;
- a peak temp one byte over the envelope;
- confirmed same-CPU time and RSS regressions.

They also assert exit 0 for advisory noise and for cross-CPU time.

Correction ([#57](https://github.com/nigel-upstart/disk-archive/issues/57), 2026-12-02):
the replay above was recorded with `redaction.Ir` at +1% and `peak_rss_bytes` at +5%.
Before #54 merged, the owner restored the earlier `bench/policy.toml` values of 2% and
10%, and the summary above now uses them. The replay was not re-run at these values.
Looser thresholds cannot turn a passing pair into a failing one, so the unchanged-source
rows still hold. The `3a06b31` real-change control still exits 1 on `bytes_uploaded` and
the `redaction.*` counters, which moved by far more than 2%. At +10%, the ~6% higher RSS
in two of those runs no longer requests a `peak_rss_bytes` confirmation.

## Issue 7 acceptance

| Criterion | Status |
| --- | --- |
| `perf` job exists, is required, writes a job summary | Job and summary exist. **Not required:** `protect main` ruleset is disabled and lists only `CI` ([#49](https://github.com/nigel-upstart/disk-archive/issues/49)). |
| Regression self-test via a throwaway PR | **Not done.** PR runs stop at `blocked-missing-baseline` until a baseline is on `main`. A PR that carries both a baseline and an injected regression is rejected by the baseline guard. |
| Ten unchanged-`main` reruns, zero false failures | **Not met:** ten total runs on `c2964b8` (one candidate plus nine reruns), with three false failures against the candidate. This is not ten reruns after the candidate, nor a study on current `main`. Tolerances remain provisional and unchanged. |
| Initial baseline after the visibility flip, with legacy-equivalent comparison | **Open.** A reviewed candidate is stored inactive in `bench/candidates/`. Activation is blocked by the false failures above and the missing promotion path ([#49](https://github.com/nigel-upstart/disk-archive/issues/49)). No trufflehog comparison collector exists ([#48](https://github.com/nigel-upstart/disk-archive/issues/48)). |
