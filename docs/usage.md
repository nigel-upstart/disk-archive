# Rust archiver usage

**Owner:** Maintainers · **Status:** Preparation draft; not an operational release guide
**Last updated:** 2026-10-24 · **Links:** [migration and recovery](migration-recovery.md), [core configuration](../crates/core/README.md), [storage](storage.md)

This draft describes the merged G CLI at `204034c3` ([application contract](../crates/archiver/README.md)),
not a validated installation. Performance and [optional profiling](profiling.md) are now
integrated; this guide still requires command validation against current main. It does not
establish cloud or migration acceptance. Do not use real roots for development validation.

## Configuration

Bucket and prefix are mandatory; neither has an identifying default. Source roots and work
location also have no personal defaults. Keep all actual settings in a gitignored `.env`,
never in tracked files, Git history, issue/PR text, command transcripts or diagnostic artifacts.
[`.env.example`](../.env.example) is a placeholder template, not runnable configuration.
Do not put AWS credentials in it.

The read-only loader selects **one** file: explicit `--env-file PATH`; otherwise an existing
`$XDG_CONFIG_HOME/disk-archive/.env`; otherwise an existing `./.env`. A nonempty XDG base must
be absolute. There is no implicit home-directory fallback. Process `DISK_ARCHIVE_*` variables
override the selected file; the files are not merged. Missing explicit or unreadable selected
files fail closed. Relative setting paths resolve against the invocation's working directory,
not the env file's directory. No configuration directory is created during lookup.

Use one `KEY=value` per line. Full-line comments and blank lines are allowed; quoted values
are literal. There is no shell expansion, interpolation, `export`, multiline syntax or inline
comment syntax. Duplicate file keys, unknown settings and empty or invalid archive settings
are errors. See the core configuration table for redaction budgets.

| Setting | Operator meaning |
| --- | --- |
| `DISK_ARCHIVE_BUCKET`, `DISK_ARCHIVE_PREFIX` | Required destination and exclusively owned, disjoint object namespace. |
| `DISK_ARCHIVE_ROOTS_ALL_FILES` | Semicolon-separated directories; direct regular files only. |
| `DISK_ARCHIVE_ROOTS_JSONL` | Semicolon-separated directories; recursive `*.jsonl` candidates. |
| `DISK_ARCHIVE_WORK_DIR` | Required for normal operation; private Rust work/state directory outside all source roots. |
| `DISK_ARCHIVE_MIN_AGE_DAYS` | Default 30; strict older-than cutoff, rechecked before processing. |
| `DISK_ARCHIVE_WORKERS` | Default available parallelism capped at 256, fallback 1; CLI `--workers` overrides it. |
| `DISK_ARCHIVE_AWS_PROFILE`, `DISK_ARCHIVE_REGION` | Optional SDK provider selection, not credentials. |
| `DISK_ARCHIVE_CA_BUNDLE` | Additional PEM trust roots; takes precedence over the read-only `AWS_CA_BUNDLE` fallback. |

The native SDK supports environment/shared-file, SSO and role providers, but **not
`credential_process`**. A profile that depends on it cannot be used. SSO authentication is an
explicit operator action outside the archiver (`aws sso login --profile '<profile>'`); it is
not part of dry-run. Native OS roots remain enabled with a CA bundle, and hostname verification
is never disabled. Corporate proxy/keychain acceptance remains separate. Ambient
`AWS_ENDPOINT_URL*` settings are rejected; production endpoint/TLS bypass flags do not exist.

### AWS SSO credentials

Refresh SSO before every mutable run, and before scheduling unattended runs:

```sh
aws sso login --profile '<profile>'
```

Use the same profile name as `DISK_ARCHIVE_AWS_PROFILE`. The archiver resolves credentials
in-process with the Rust SDK. It does not read the AWS CLI's cached role credentials, so a
working `aws sts get-caller-identity` is **not** proof that the archiver can authenticate.

- `Error: Credentials` means the SDK credential provider chain could not produce credentials,
  so the final S3 attempt was not sent. It does not prove nothing reached S3: an earlier retry
  attempt or request may have, for example an upload whose verification HEAD then failed. Typical causes are an expired, missing or rejected
  SSO session. Files whose upload or verification failed this way are retained, not deleted;
  the next run re-verifies them. Run `aws sso login --profile '<profile>'` and rerun.
- `Error: Store` remains the class for network, TLS, timeout and S3 service failures, including
  an unreachable SSO portal whose credential lookup outlasts the S3 operation timeout.
- Legacy-format profiles (`sso_start_url` set directly, with no `sso_session`) cannot refresh
  their token. The SDK sends the cached token to the SSO portal without checking its local
  expiry, while the AWS CLI rejects an expired legacy token locally. Prefer an `sso_session`
  profile, which the SDK refreshes while its registration is valid.
- Neither error prints profile, account, role, token or bucket values. Do not paste the SSO
  cache, `aws configure export-credentials` output or exported credentials into reports.

## Metadata-only dry-run

Once the merged CLI is validated, these are the intended invocations for an already-built
binary (angle-bracket arguments are placeholders, not values to paste unchanged):

```sh
disk-archive --help
disk-archive --env-file '<local-env-file>' --dry-run --limit 10
```

Dry-run performs no explicit writes or network operations: no state DB, work directory, lock,
temporary archive or profile file. It returns before runtime, scanner, SDK or credential-provider
initialization and does not read source content. It reports metadata eligibility and retained entries/subtrees;
`redaction=unknown verification=unknown` means those stages did **not** run. It cannot establish
secret cleanliness or predict compression. Filesystem metadata behavior and unrelated readers
remain environmental assumptions; see [ADR 004](adr/004-dry-run.md).

Do not wrap dry-run in output redirection to a new file and call that a no-write system test.
Use an already-built executable when testing the contract: Cargo itself can write build files.
Profiling-enabled builds must preserve the same early return without creating exporters,
listeners or profile artifacts. See the [profiling guide](profiling.md) for synthetic diagnostics.

## Normal operation: destructive, cooperative ownership required

**Before any normal Rust start, the operator must stop the old Python archiver job and every
eligible writer.** Disable automatic restarts for the cutover. This instruction is not authority
for development workers to inspect, stop or modify production processes or files.

`--quiescent` is an attestation, not a mechanism that freezes writers. Every writer must honor
exclusive advisory locks on the configured root directories, including writes through existing
descriptors or descendant paths. Keep writers stopped unless that protocol is enforced. A work
lock excludes another Rust invocation, not arbitrary writers. Without cooperative ownership,
use metadata-only dry-run; automatic deletion is not safe.

Roots cannot overlap each other or the work directory. Root/descendant directories and files
must belong to the effective user and exclude group/world writes. Every absolute root component
and source-parent component is opened without following symlinks; symlinks, special sources and
multiply linked source files are rejected. Root descriptors/locks stay held through cleanup and
unlink. A fresh upload capability is bound to the source device/inode, size, mtime, ctime and
SHA-256; deletion rehashes the descriptor and compares the pathname's fresh stat before unlink
and parent fsync. These checks do not make unlink atomic against an uncooperative writer or
ancestor namespace changes. Keep that namespace stable; never disable checks to force admission.

The intended small cutover invocation, only after validation and operator approval, is:

```sh
disk-archive --env-file '<local-env-file>' --quiescent --limit 1 --workers 1
```

Normal operation can redact/replace local files before uploading and deleting them. Successful
redaction restores mtime/atime at replacement; later reads may advance atime and ctime changes.
The candidate limit is not a promise of that many successful deletions. `--limit 0` is **not**
dry-run: mutable setup and manifest publication can still occur. Options are strict: unknown,
duplicate, malformed and missing values fail without printing operational values.

`--workers` accepts 1–256; `--queue-capacity` accepts 1–1024. The CLI requires
`--blocking-threads` to be at least workers + 2 (and at most 512). Smaller queues do not remove
per-file scan limits. Defaults are queue capacity = workers and blocking threads = workers + 2.
The merged CLI caps each source/rewrite at 64 MiB; over-budget,
partial, interrupted or unsupported-encoding scans retain the source rather than upload an
unverified result. `UnsupportedEncoding` is a source-retained block, not a successful redaction
or proof of universal scanner completeness. A literal secret in a session-JSON carrier with
escapes can block the entire file; this backlog remains local pending offset-aware redaction
([issue #18](https://github.com/nigel-upstart/disk-archive/issues/18)). Do not upload blocked originals.
The native scanner is in-process and does no credential validation. Optional
TruffleHog comparison is a separate cross-check, never the production hot path or ground truth;
this CLI does not advertise a `--cross-check` option.

Observe `deleted`, `retained` and `namespace_conflicts` on stdout, not just the exit status.
The stdout line is unchanged. When a mutable run completes with retentions, the CLI also writes
one best-effort line to stderr, for example `retention: unsupported_encoding=2 scan_bounds=1`. Only nonzero
counts are shown. The counts sum to `retained`; `namespace_conflict` is part of that total,
not an additional retention. The counts describe retention events (including outstanding intents
and inaccessible entries or subtrees), not a census of unique files. Dry-run, cancellation and
run-level errors produce no retention breakdown.

| Category | What was observed |
| --- | --- |
| `discovery` | Traversal, metadata or key encoding prevented admission. |
| `outside_roots` | An outstanding upload intent is outside the configured roots. |
| `namespace_conflict` | A selected generation collided with a write-once key's Deleted history. |
| `unsupported_encoding` | The native scanner explicitly rejected an encoding it could not safely handle for redaction. This does not identify the encoding or disclose whether a particular secret was present. |
| `scan_bounds` | A scan hit a resource limit such as a line, match or finding bound. |
| `scan_incomplete` | A read/engine failure, missing EOF, mismatched counts or ignored callback rejection prevented a complete scan. |
| `redaction_failed` | Building a redaction plan or applying the rewrite (including the fallback) failed. |
| `verification_failed` | Local post-rewrite verification failed without a more specific scan reason, or the fallback could not establish a clean output. This is not remote verification. |
| `blocked` | Another local scan failure blocked the file without a more specific reason. |
| `source_changed` | Source safety, eligibility or identity could not be confirmed. |
| `budget` | The candidate operation reported a resource limit. |
| `io` | Local filesystem I/O failed. |
| `credentials` | Storage could not resolve credentials for a candidate operation. |
| `store` | Another storage error occurred during preparation, upload or remote verification. |
| `other` | Another candidate error prevented completion. |

Specific scan reasons can occur in the initial or verification scan. Each retained event is counted
once; these more specific outcomes still use the existing Blocked state and do not add to a generic
`blocked` count. The breakdown contains no paths, finding values, credentials, SDK diagnostics or
state records.
Use [recovery](migration-recovery.md) for cancellation, conflicts and retained files.
The 51 synchronous production-source obligations carry Verus proof claims; the async application
and its filesystem, SDK and privacy adapters are tested/reviewed code, not a whole-application theorem.

### OpenTelemetry metrics

Pass `--otlp-metrics` with `--quiescent` to send one OTLP/HTTP protobuf batch after a
completed mutable run. A local Collector listening on `http://localhost:4318/v1/metrics`
works with the default endpoint. Set `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` for a complete
metrics URL or `OTEL_EXPORTER_OTLP_ENDPOINT` for a base URL. The metrics URL takes
precedence, and the base URL gets `/v1/metrics` appended. Set either value in the selected
`.env` file or override it with a non-empty value in the process environment. Use an HTTP
or HTTPS URL without user info, query parameters or a fragment. HTTPS uses system trust roots.

| Metric | Value |
| --- | --- |
| `disk_archive.files.archived` | Delta count of completed archives whose sources were deleted in this run, from the CLI's `deleted` count. |
| `disk_archive.files.retained` | Delta count of retention events by the CLI's fixed `reason` labels. Reasons with zero events are omitted. |
| `disk_archive.run.duration` | One histogram observation in seconds, covering mutable setup and archive shutdown. |

The resource contains the fixed `service.name=disk-archive`. Payloads carry only the metrics
above and their static labels. Ambient OTLP headers and resource attributes stay local.
The exporter uses a direct connection, with a two-second total wait budget and no retry.
Setup and delivery failures are silent. Archive verification, deletion, the CLI summary
and exit status are independent of the receiver. Dry-run, cancelled runs and runs that
fail before producing a terminal report do not export.

## Validation still required

The invocation forms above were reconciled with merged `cli.rs`, `main.rs` and configuration
source, not executed as a guide walkthrough. Validate help, configuration rejection and
metadata-only dry-run against current main using an already-built binary in an
isolated synthetic environment with no ambient credentials or personal configuration. Validate
the normal command only against synthetic roots and the approved loopback SDK fixture, never
by pasting it against live roots or S3. Final hooks, `task check`, CI and independent integrated
review remain required; preparation does not supply those receipts.
