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
exists anywhere in `main` history. Changes that touch `bench/baseline/` must therefore be
squash-merged, so no intermediate commit carries baseline JSON into `main` history.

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
| Runner | `ubuntu24` image `20261122.23.1`, kernel `7.0.0-1018-aws`, Intel Xeon 6975P-C, `nproc` 4 |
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

**Result:** 1 of 2 unchanged-`main` noise runs fail against the candidate (3 runs on `c2964b8` including the candidate).

| Metric | Min of run medians | Max of run medians | Spread |
| --- | ---: | ---: | ---: |
| `cpu_system` | 0.160159 | 0.171293 | 6.95% |
| `cpu_total` | 5.92669 | 6.01671 | 1.52% |
| `cpu_user` | 5.76192 | 5.84386 | 1.42% |
| `gzip_sha256.D1mr` | 6305 | 6305 | 0.00% |
| `gzip_sha256.D1mw` | 9937 | 9937 | 0.00% |
| `gzip_sha256.DLmr` | 23 | 23 | 0.00% |
| `gzip_sha256.DLmw` | 5765 | 5765 | 0.00% |
| `gzip_sha256.I1mr` | 537 | 537 | 0.00% |
| `gzip_sha256.ILmr` | 508 | 508 | 0.00% |
| `gzip_sha256.Ir` | 6.23732e+06 | 6.23732e+06 | 0.00% |
| `involuntary_context_switches` | 275 | 285.5 | 3.82% |
| `peak_rss_bytes` | 1.29808e+08 | 1.30482e+08 | 0.52% |
| `redaction.D1mr` | 202233 | 202233 | 0.00% |
| `redaction.D1mw` | 147697 | 147697 | 0.00% |
| `redaction.DLmr` | 6242 | 6242 | 0.00% |
| `redaction.DLmw` | 66854 | 66854 | 0.00% |
| `redaction.I1mr` | 5597 | 5598 | 0.02% |
| `redaction.ILmr` | 3514 | 3515 | 0.03% |
| `redaction.Ir` | 4.87883e+07 | 4.87883e+07 | 0.00% |
| `scanner.D1mr` | 109691 | 128618 | 17.25% |
| `scanner.D1mw` | 92518 | 94378 | 2.01% |
| `scanner.DLmr` | 39423 | 39451 | 0.07% |
| `scanner.DLmw` | 21743 | 22700 | 4.40% |
| `scanner.I1mr` | 1844 | 1859 | 0.81% |
| `scanner.ILmr` | 1189 | 1191 | 0.17% |
| `scanner.Ir` | 1.57711e+08 | 1.57713e+08 | 0.00% |
| `voluntary_context_switches` | 5735 | 5781.5 | 0.81% |
| `wall` | 5.27267 | 5.32922 | 1.07% |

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

## Issue 7 acceptance

| Criterion | Status |
| --- | --- |
| `perf` job exists, is required, writes a job summary | Job and summary exist. **Not required:** `protect main` ruleset is disabled and lists only `CI` ([#49](https://github.com/nigel-upstart/disk-archive/issues/49)). |
| Regression self-test via a throwaway PR | **Not done.** PR runs stop at `blocked-missing-baseline` until a baseline is on `main`. A PR that carries both a baseline and an injected regression is rejected by the baseline guard. |
| Ten unchanged-`main` reruns, zero false failures | **Ran, failed:** see the noise table. Tolerances were not changed. |
| Initial baseline after the visibility flip, with legacy-equivalent comparison | **Open.** A reviewed candidate is stored inactive in `bench/candidates/`. Activation is blocked by the false failures above and the missing promotion path ([#49](https://github.com/nigel-upstart/disk-archive/issues/49)). No trufflehog comparison collector exists ([#48](https://github.com/nigel-upstart/disk-archive/issues/48)). |
